"""Stage 2: Security Filter - Sigma rules via Chainsaw with pure-Python Sigma fallback.

Reduces thousands of raw Windows/Sysmon log events down to dozens of suspicious
alerts using zero GPU and negligible CPU/RAM, making CPU-only local SLMs viable.
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from muharraqi.soc.log_loader import normalize_event
from muharraqi.soc.models import SigmaAlert, SigmaRule, WindowsLogEvent

__all__ = [
    "DEFAULT_LINUX_RULES_PATH",
    "DEFAULT_RULES_PATH",
    "SigmaFilterEngine",
    "chainsaw_available",
    "deobfuscate_command",
    "find_chainsaw_binary",
    "load_sigma_rules",
]

_RULES_DIR = Path(__file__).resolve().parent / "rules"
DEFAULT_RULES_PATH = _RULES_DIR / "sigma_windows_sysmon.json"
DEFAULT_LINUX_RULES_PATH = _RULES_DIR / "sigma_linux_audit.json"


def find_chainsaw_binary(explicit_path: str | Path | None = None) -> Path | None:
    """Locate ``chainsaw`` / ``chainsaw.exe`` if installed."""
    if explicit_path:
        candidate = Path(explicit_path)
        if candidate.is_file():
            return candidate
    found = shutil.which("chainsaw")
    if found:
        return Path(found)
    return None


def chainsaw_available(explicit_path: str | Path | None = None) -> bool:
    """Return True if the Chainsaw binary is available on this machine."""
    return find_chainsaw_binary(explicit_path) is not None


def _parse_rule_dict(
    item: Mapping[str, Any], *, default_platforms: tuple[str, ...] = ()
) -> SigmaRule:
    raw_platforms = item.get("platforms")
    platforms = (
        tuple(str(p).lower() for p in raw_platforms)
        if isinstance(raw_platforms, (list, tuple))
        else default_platforms
    )
    return SigmaRule(
        rule_id=str(item.get("rule_id") or item.get("id") or "custom-rule"),
        title=str(item.get("title") or "Unnamed Sigma Rule"),
        title_ar=str(item.get("title_ar") or ""),
        level=str(item.get("level") or "medium").lower(),
        description=str(item.get("description") or ""),
        logsource_category=str(item.get("logsource_category") or ""),
        platforms=platforms,
        event_ids=tuple(int(x) for x in item.get("event_ids", ())),
        tags=tuple(str(t) for t in item.get("tags", ())),
        mitre_techniques=tuple(str(t).upper() for t in item.get("mitre_techniques", ())),
        match_all={
            str(k): [str(v) for v in vals]
            for k, vals in dict(item.get("match_all", {})).items()
        },
        match_any=tuple(
            {str(k): [str(v) for v in vals] for k, vals in dict(group).items()}
            for group in item.get("match_any", ())
        ),
        exclude={
            str(k): [str(v) for v in vals]
            for k, vals in dict(item.get("exclude", {})).items()
        },
    )


def load_sigma_rules(path: Path | str | None = None) -> list[SigmaRule]:
    """Load built-in Sigma rules (Windows Workstation/Server + Linux Audit) or a custom catalog."""
    if path is not None:
        target = Path(path)
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"Expected a JSON list of Sigma rules in {target}")
        return [_parse_rule_dict(item) for item in data if isinstance(item, Mapping)]

    rules: list[SigmaRule] = []
    win_data = json.loads(DEFAULT_RULES_PATH.read_text(encoding="utf-8"))
    if isinstance(win_data, list):
        rules.extend(
            _parse_rule_dict(item, default_platforms=("windows",))
            for item in win_data
            if isinstance(item, Mapping)
        )
    if DEFAULT_LINUX_RULES_PATH.exists():
        lin_data = json.loads(DEFAULT_LINUX_RULES_PATH.read_text(encoding="utf-8"))
        if isinstance(lin_data, list):
            rules.extend(
                _parse_rule_dict(item, default_platforms=("linux",))
                for item in lin_data
                if isinstance(item, Mapping)
            )
    return rules


def _event_field_value(event: WindowsLogEvent, field_name: str) -> str:
    lookup = {
        "image": event.image,
        "command_line": event.command_line,
        "commandline": event.command_line,
        "parent_image": event.parent_image,
        "parentimage": event.parent_image,
        "parent_command_line": event.parent_command_line,
        "target_image": event.target_image,
        "targetimage": event.target_image,
        "target_filename": event.target_filename,
        "targetfilename": event.target_filename,
        "target_object": event.target_object,
        "targetobject": event.target_object,
        "source_image": event.source_image,
        "sourceimage": event.source_image,
        "granted_access": event.granted_access,
        "grantedaccess": event.granted_access,
        "details": event.details,
        "user": event.user,
        "channel": event.channel,
        "hostname": event.hostname,
    }
    key = field_name.lower()
    if key in lookup:
        return lookup[key]
    raw_val = event.raw.get(field_name)
    return "" if raw_val is None else str(raw_val)


_CARET_OBF_RE = re.compile(r"\^([A-Za-z0-9._:/\\-])")
_BACKTICK_OBF_RE = re.compile(r"`([A-Za-z0-9._:/\\-])")
_STR_CONCAT_RE = re.compile(r"""(['"])\s*\+\s*\1""")
_CHAR_ARRAY_RE = re.compile(r"\[char\[\]\]\s*\(\s*([0-9,\s]+)\s*\)", re.IGNORECASE)
_SINGLE_CHAR_SEQ_RE = re.compile(r"(?:\[char\]\s*\d+\s*\+?\s*){3,}", re.IGNORECASE)
_FORMAT_OP_RE = re.compile(
    r"""['"]([^'"]*\{\d+\}[^'"]*)['"]\s*-f\s*((?:['"][^'"]*['"]\s*,?\s*)+)""",
    re.IGNORECASE,
)
_INLINE_B64_RE = re.compile(
    r"""FromBase64String\s*\(\s*['"]([A-Za-z0-9+/]{16,}={0,2})['"]\s*\)""",
    re.IGNORECASE,
)
_BYTE_ARRAY_RE = re.compile(
    r"\[byte\[\]\]\s*\(\s*((?:0x[0-9a-fA-F]{1,2}|\d{1,3})(?:\s*,\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})){3,})\s*\)",
    re.IGNORECASE,
)


def _decode_ps_byte_arrays(text: str) -> list[str]:
    decoded_tokens: list[str] = []
    for m in _BYTE_ARRAY_RE.finditer(text):
        raw_vals = re.findall(r"0x[0-9a-fA-F]{1,2}|\d{1,3}", m.group(1))
        byte_list: list[int] = []
        for tok in raw_vals:
            val = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
            if 0 <= val <= 255:
                byte_list.append(val)
        if len(byte_list) >= 4:
            decoded = bytes(byte_list).decode("utf-8", errors="ignore").strip()
            if len(decoded) >= 4:
                decoded_tokens.append(decoded)
    return decoded_tokens


def _decode_ps_inline_base64(text: str) -> list[str]:
    decoded_tokens: list[str] = []
    for m in _INLINE_B64_RE.finditer(text):
        blob = m.group(1)
        try:
            raw = base64.b64decode(blob, validate=True)
        except Exception:  # noqa: BLE001
            continue
        for enc in ("utf-8", "utf-16le"):
            try:
                buf = raw[: len(raw) - (len(raw) % 2)] if enc == "utf-16le" else raw
                s = buf.decode(enc, errors="ignore").strip()
            except Exception:  # noqa: BLE001
                continue
            if len(s) >= 6:
                decoded_tokens.append(s)
                break
    return decoded_tokens


def _decode_ps_char_arrays(text: str) -> list[str]:
    decoded_tokens: list[str] = []
    for m in _CHAR_ARRAY_RE.finditer(text):
        nums = [int(n) for n in re.findall(r"\d+", m.group(1))]
        chars = [chr(n) for n in nums if 32 <= n < 127]
        if len(chars) >= 3:
            decoded_tokens.append("".join(chars))
    for m in _SINGLE_CHAR_SEQ_RE.finditer(text):
        nums = [int(n) for n in re.findall(r"\d+", m.group(0))]
        chars = [chr(n) for n in nums if 32 <= n < 127]
        if len(chars) >= 3:
            decoded_tokens.append("".join(chars))
    return decoded_tokens


def _decode_ps_format_ops(text: str) -> list[str]:
    decoded_tokens: list[str] = []
    for m in _FORMAT_OP_RE.finditer(text):
        template = m.group(1)
        args = re.findall(r"""['"]([^'"]*)['"]""", m.group(2))
        if not args:
            continue
        try:
            def _replace_slot(km: re.Match[str], vals: list[str] = args) -> str:
                idx = int(km.group(1))
                return vals[idx] if idx < len(vals) else km.group(0)

            resolved = re.sub(r"\{(\d+)\}", _replace_slot, template)
            if resolved != template:
                decoded_tokens.append(resolved)
        except (IndexError, ValueError):
            continue
    return decoded_tokens


def deobfuscate_command(text: str) -> str:
    """Normalize cmd ^ carets, PowerShell backticks, '+' concat, [char[]], and -f format ops."""
    if not text:
        return text
    cleaned = _CARET_OBF_RE.sub(r"\1", text)
    cleaned = _BACKTICK_OBF_RE.sub(r"\1", cleaned)
    cleaned = _STR_CONCAT_RE.sub("", cleaned)
    extras = [
        *_decode_ps_char_arrays(cleaned),
        *_decode_ps_byte_arrays(cleaned),
        *_decode_ps_format_ops(cleaned),
        *_decode_ps_inline_base64(cleaned),
    ]
    if extras:
        cleaned = f"{cleaned} {' '.join(extras)} "
    return cleaned


def _match_field_clause(event: WindowsLogEvent, spec: str, patterns: Sequence[str]) -> bool:
    """Evaluate a Sigma-style field matcher (e.g. ``image|endswith``, ``command_line|contains``)."""
    parts = spec.split("|")
    field_name = parts[0]
    modifiers = {m.lower() for m in parts[1:]}
    value = _event_field_value(event, field_name)
    if not value:
        return False

    candidates = [value]
    if field_name.lower() in {"command_line", "commandline", "details"}:
        deobf = deobfuscate_command(value)
        if deobf != value:
            candidates.append(deobf)

    def _one_matches_val(target: str, pat: str) -> bool:
        val_lower = target.lower()
        pat_lower = pat.lower()
        if "re" in modifiers:
            return bool(re.search(pat, target, flags=re.IGNORECASE))
        if "endswith" in modifiers:
            return val_lower.endswith(pat_lower)
        if "startswith" in modifiers:
            return val_lower.startswith(pat_lower)
        if "exact" in modifiers:
            return val_lower == pat_lower
        return pat_lower in val_lower

    for candidate in candidates:
        if "all" in modifiers:
            if all(_one_matches_val(candidate, p) for p in patterns):
                return True
        elif any(_one_matches_val(candidate, p) for p in patterns):
            return True
    return False


def _match_clause_group(event: WindowsLogEvent, group: Mapping[str, Sequence[str]]) -> bool:
    if not group:
        return True
    return all(_match_field_clause(event, spec, pats) for spec, pats in group.items())


def _rule_matches_event(rule: SigmaRule, event: WindowsLogEvent) -> bool:
    if rule.platforms and event.platform.lower() not in rule.platforms:
        return False
    if rule.event_ids and event.event_id not in rule.event_ids:
        return False
    if rule.match_all and not _match_clause_group(event, rule.match_all):
        return False
    if rule.match_any and not any(_match_clause_group(event, grp) for grp in rule.match_any):
        return False
    if rule.exclude and any(
        _match_field_clause(event, spec, pats) for spec, pats in rule.exclude.items()
    ):
        return False
    return bool(rule.match_all or rule.match_any)


class SigmaFilterEngine:
    """Stage 2 filter supporting Chainsaw (.evtx), built-in & hot-reloaded custom Sigma rules."""

    def __init__(
        self,
        *,
        rules: Sequence[SigmaRule] | None = None,
        custom_rules_path: str | Path | None = None,
        chainsaw_path: str | Path | None = None,
        sigma_rules_dir: str | Path | None = None,
        chainsaw_mapping: str | Path | None = None,
    ) -> None:
        self._base_rules: tuple[SigmaRule, ...] = (
            tuple(rules) if rules is not None else tuple(load_sigma_rules())
        )
        self.custom_rules_path: Path | None = Path(custom_rules_path) if custom_rules_path else None
        self._custom_rules: list[SigmaRule] = []
        self.rules: tuple[SigmaRule, ...] = self._base_rules
        if self.custom_rules_path is not None and self.custom_rules_path.exists():
            self.reload_custom_rules()

        self.chainsaw_binary = find_chainsaw_binary(chainsaw_path)
        self.sigma_rules_dir = Path(sigma_rules_dir) if sigma_rules_dir else None
        if chainsaw_mapping:
            self.chainsaw_mapping: Path | None = Path(chainsaw_mapping)
        elif self.chainsaw_binary is not None:
            auto_map = self.chainsaw_binary.parent / "mappings" / "sigma-event-logs-all.yml"
            self.chainsaw_mapping = auto_map if auto_map.exists() else None
        else:
            self.chainsaw_mapping = None

        self._external_rules_count: int | None = None

    @property
    def custom_rules_count(self) -> int:
        """Number of analyst-approved custom Sigma rules active in Stage 2."""
        return len(self._custom_rules)

    def reload_custom_rules(self) -> int:
        """Hot-reload analyst-approved custom Sigma rules from disk into active Stage 2 rules."""
        if self.custom_rules_path is None or not self.custom_rules_path.exists():
            self._custom_rules = []
            self.rules = self._base_rules
            return 0
        raw = json.loads(self.custom_rules_path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError(f"Expected JSON list in {self.custom_rules_path}")
        loaded = [_parse_rule_dict(item) for item in raw if isinstance(item, Mapping)]
        self._custom_rules = loaded
        self.rules = (*self._base_rules, *loaded)
        return len(loaded)

    def promote_custom_rule(self, rule_dict: Mapping[str, Any]) -> SigmaRule:
        """Validate, persist, and immediately hot-load an approved Sigma rule into Stage 2."""
        parsed = _parse_rule_dict(rule_dict)
        if not (parsed.match_all or parsed.match_any):
            raise ValueError("Custom Sigma rule must define at least one match_all or match_any.")
        if self.custom_rules_path is not None:
            self.custom_rules_path.parent.mkdir(parents=True, exist_ok=True)
            existing: list[dict[str, Any]] = []
            if self.custom_rules_path.exists():
                loaded_raw = json.loads(self.custom_rules_path.read_text(encoding="utf-8"))
                if isinstance(loaded_raw, list):
                    existing = [
                        dict(x)
                        for x in loaded_raw
                        if isinstance(x, Mapping) and str(x.get("rule_id") or "") != parsed.rule_id
                    ]
            existing.append(dict(rule_dict))
            tmp_path = self.custom_rules_path.with_suffix(".json.tmp")
            tmp_path.write_text(
                json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            tmp_path.replace(self.custom_rules_path)
            self.reload_custom_rules()
        else:
            self._custom_rules = [r for r in self._custom_rules if r.rule_id != parsed.rule_id]
            self._custom_rules.append(parsed)
            self.rules = (*self._base_rules, *self._custom_rules)
        return parsed

    @property
    def active_backend(self) -> str:
        if self.chainsaw_binary and self.sigma_rules_dir and self.sigma_rules_dir.exists():
            return "chainsaw+python_sigma"
        return "python_sigma"

    @property
    def external_sigma_rules_count(self) -> int:
        """Count external official SigmaHQ ``.yml/.yaml`` files configured for Chainsaw."""
        if self._external_rules_count is not None:
            return self._external_rules_count
        if self.sigma_rules_dir is None or not self.sigma_rules_dir.exists():
            self._external_rules_count = 0
            return 0
        count = sum(
            1
            for p in self.sigma_rules_dir.rglob("*")
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        )
        self._external_rules_count = count
        return count

    def filter_events(
        self,
        events: Iterable[WindowsLogEvent],
        *,
        enabled: bool = True,
    ) -> list[SigmaAlert]:
        """Run Sigma rules over normalized Windows/Sysmon events.

        When ``enabled=False`` (used by the ``llm_only`` ablation in RQ2), every
        event is wrapped as an unfiltered ``raw_bypass`` alert so the LLM sees
        raw unscreened telemetry.
        """
        alerts: list[SigmaAlert] = []
        counter = 0

        for idx, event in enumerate(events, start=1):
            if not enabled:
                counter += 1
                alerts.append(
                    SigmaAlert(
                        alert_id=f"RAW-{counter:04d}",
                        rule_id="raw_bypass",
                        rule_title=f"Unfiltered Event ID {event.event_id}",
                        severity="unknown",
                        backend="raw_bypass",
                        event=event,
                        matched_tags=(),
                        rule_description="Passed directly to LLM without Sigma pre-filtering.",
                    )
                )
                continue

            # Keep highest-severity matching rule per event to avoid alert duplication.
            matched_rules = [r for r in self.rules if _rule_matches_event(r, event)]
            if not matched_rules:
                continue
            severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            best_rule = max(matched_rules, key=lambda r: severity_rank.get(r.level, 0))
            counter += 1
            alerts.append(
                SigmaAlert(
                    alert_id=f"SIG-{counter:04d}-E{idx}",
                    rule_id=best_rule.rule_id,
                    rule_title=best_rule.title,
                    rule_title_ar=best_rule.title_ar,
                    severity=best_rule.level,
                    backend="python_sigma",
                    event=event,
                    matched_tags=best_rule.tags,
                    mitre_techniques=best_rule.mitre_techniques,
                    rule_description=best_rule.description,
                )
            )
        return alerts

    def hunt_evtx_with_chainsaw(
        self,
        evtx_path: Path | str,
        *,
        timeout_seconds: float = 120.0,
    ) -> list[SigmaAlert]:
        """Execute ``chainsaw hunt`` on an ``.evtx`` file or directory if Chainsaw is installed."""
        if self.chainsaw_binary is None:
            raise RuntimeError(
                "Chainsaw binary is not installed or not in PATH. "
                "Use JSON/JSONL logs with the built-in Python Sigma engine, or install Chainsaw."
            )
        if self.sigma_rules_dir is None or not self.sigma_rules_dir.exists():
            raise RuntimeError(
                "Chainsaw Sigma rules directory is not configured (localsoc.sigma_rules_dir)."
            )

        target_sigma_dir = self.sigma_rules_dir
        win_subdir = target_sigma_dir / "windows"
        if win_subdir.is_dir():
            target_sigma_dir = win_subdir

        cmd = [
            str(self.chainsaw_binary),
            "hunt",
            str(Path(evtx_path)),
            "-s",
            str(target_sigma_dir),
            "--json",
            "--skip-errors",
        ]
        if self.chainsaw_mapping and self.chainsaw_mapping.exists():
            cmd.extend(["--mapping", str(self.chainsaw_mapping)])

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Chainsaw failed (exit {proc.returncode}): {proc.stderr.strip()}")

        payload = json.loads(proc.stdout or "[]")
        alerts: list[SigmaAlert] = []
        if not isinstance(payload, list):
            return alerts
        tech_re = re.compile(r"(?:attack\.)?(t\d{4}(?:\.\d{3})?)", re.IGNORECASE)
        for idx, item in enumerate(payload, start=1):
            if not isinstance(item, Mapping):
                continue
            doc = item.get("document", {})
            raw_event = doc.get("data", {}).get("Event", {}) if isinstance(doc, Mapping) else {}
            event = normalize_event(raw_event if isinstance(raw_event, Mapping) else {})
            tags = tuple(str(t) for t in item.get("tags", ()))
            techs = tuple(
                dict.fromkeys(
                    m.group(1).upper()
                    for tag in tags
                    if (m := tech_re.search(tag)) is not None
                )
            )
            alerts.append(
                SigmaAlert(
                    alert_id=f"CS-{idx:04d}",
                    rule_id=str(item.get("id") or f"chainsaw-{idx}"),
                    rule_title=str(item.get("name") or "Chainsaw Sigma Detection"),
                    severity=str(item.get("level") or "high").lower(),
                    backend="chainsaw",
                    event=event,
                    matched_tags=tags,
                    mitre_techniques=techs,
                    rule_description=str(item.get("group") or ""),
                )
            )
        return alerts
