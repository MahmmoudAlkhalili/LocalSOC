"""Stage 4: Okapi BM25 Retriever over official MITRE ATT&CK Enterprise Windows techniques.

Zero neural embeddings, zero GPU, negligible RAM (<5 MB), and deterministic
top-K retrieval so a small 1B-3B LLM selects from grounded candidates instead
of hallucinating ATT&CK IDs from memory.
"""

from __future__ import annotations

import contextlib
import json
import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

from muharraqi.soc.models import MitreCandidate, MitreTechnique

__all__ = [
    "DEFAULT_MITRE_PATH",
    "MitreBM25Retriever",
    "load_mitre_techniques",
    "tokenize_security_text",
]

DEFAULT_MITRE_PATH = Path(__file__).resolve().parent / "datasets" / "mitre_attack_windows.json"
EXTRA_SERVER_LINUX_MITRE_PATH = (
    Path(__file__).resolve().parent / "datasets" / "mitre_attack_server_linux_keywords.json"
)
SUPPORTED_STIX_PLATFORMS: frozenset[str] = frozenset({"windows", "linux"})

_TOKEN_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._\\/:$-]*")

_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "into",
        "using",
        "used",
        "can",
        "are",
        "may",
        "such",
        "their",
        "other",
        "windows",
        "microsoft",
        "system32",
        "c:",
        "exe",
    }
)


def tokenize_security_text(text: str) -> list[str]:
    """Security-aware tokenizer preserving ATT&CK IDs, flags, binaries, and path tails."""
    tokens: list[str] = []
    lowered = text.lower()
    for match in _TOKEN_RE.finditer(lowered):
        raw = match.group(0).strip("._:/\\-")
        if not raw or len(raw) < 2:
            continue
        # Keep full compound token (e.g. t1059.001, powershell.exe, currentversion\run)
        if raw not in _STOPWORDS:
            tokens.append(raw)
        # Also split path segments and dotted tokens so 'C:\Windows\System32\vssadmin.exe'
        # emits 'vssadmin.exe' and 'vssadmin'.
        for sub in re.split(r"[\\/:.=_-]+", raw):
            sub = sub.strip()
            if len(sub) >= 2 and sub not in _STOPWORDS and sub != raw:
                tokens.append(sub)
    return tokens


def _load_curated_index() -> dict[str, MitreTechnique]:
    """Load bundled curated Windows + Windows Server + Linux telemetry keywords/mitigations."""
    out: dict[str, MitreTechnique] = {}
    for catalog_path in (DEFAULT_MITRE_PATH, EXTRA_SERVER_LINUX_MITRE_PATH):
        if not catalog_path.exists():
            continue
        raw = json.loads(catalog_path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            continue
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            tid = str(item["technique_id"]).upper()
            existing = out.get(tid)
            kws = tuple(str(k) for k in item.get("keywords", ()))
            plats = tuple(str(p) for p in item.get("platforms", ("Windows",)))
            if existing is not None:
                merged_kws = tuple(dict.fromkeys([*existing.keywords, *kws]))
                merged_plats = tuple(dict.fromkeys([*existing.platforms, *plats]))
                out[tid] = MitreTechnique(
                    technique_id=tid,
                    name=existing.name,
                    tactics=existing.tactics,
                    description=existing.description,
                    detection=existing.detection,
                    mitigation=existing.mitigation or str(item.get("mitigation", "")),
                    keywords=merged_kws,
                    platforms=merged_plats,
                )
            else:
                out[tid] = MitreTechnique(
                    technique_id=tid,
                    name=str(item["name"]),
                    tactics=tuple(str(t) for t in item.get("tactics", ())),
                    description=str(item.get("description", "")),
                    detection=str(item.get("detection", "")),
                    mitigation=str(item.get("mitigation", "")),
                    keywords=kws,
                    platforms=plats,
                )
    return out


def _load_stix_bundle(
    bundle: Mapping[str, Any],
    *,
    enrich_with_curated: bool = True,
) -> list[MitreTechnique]:
    """Parse an official MITRE ATT&CK STIX 2.1 ``enterprise-attack.json`` file.

    Loads all active **Windows and Linux** Enterprise techniques and enriches
    them with curated Windows Server & Linux telemetry keywords so Okapi BM25
    maintains top-K precision across 500+ official techniques.
    """
    curated = _load_curated_index() if enrich_with_curated else {}
    techniques: list[MitreTechnique] = []
    seen_ids: set[str] = set()
    for obj in bundle.get("objects", []):
        if not isinstance(obj, Mapping):
            continue
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        raw_platforms = [str(p) for p in obj.get("x_mitre_platforms", ())]
        low_platforms = {p.lower() for p in raw_platforms}
        if low_platforms and not (low_platforms & SUPPORTED_STIX_PLATFORMS):
            continue
        tech_id = ""
        for ref in obj.get("external_references", []):
            if isinstance(ref, Mapping) and ref.get("source_name") == "mitre-attack":
                tech_id = str(ref.get("external_id") or "").upper()
                break
        if not tech_id or tech_id in seen_ids:
            continue
        seen_ids.add(tech_id)
        tactics = tuple(
            str(phase.get("phase_name", "")).replace("-", " ").title()
            for phase in obj.get("kill_chain_phases", [])
            if isinstance(phase, Mapping) and phase.get("phase_name")
        )
        cur = curated.get(tech_id)
        keep_plats = tuple(
            p for p in raw_platforms if p.lower() in {"windows", "linux", "containers"}
        ) or (cur.platforms if cur else ("Windows",))
        techniques.append(
            MitreTechnique(
                technique_id=tech_id,
                name=str(obj.get("name") or tech_id),
                tactics=tactics or (cur.tactics if cur else ("Execution",)),
                description=str(obj.get("description") or "")[:900],
                detection=str(obj.get("x_mitre_detection") or "")[:500],
                mitigation=(
                    cur.mitigation
                    if cur and cur.mitigation
                    else (
                        "Isolate suspicious activity, verify process tree and user authorization, "
                        "and follow the incident response playbook for this ATT&CK technique."
                    )
                ),
                keywords=cur.keywords if cur else (),
                platforms=keep_plats,
            )
        )
    if enrich_with_curated:
        # Preserve widely cited Windows/Linux Sigma IDs (e.g. T1562.001, T1070.001, T1070.002)
        # even if newer STIX releases revoked/migrated them, so SigmaHQ tags stay 100% grounded.
        for tid, cur in curated.items():
            if tid not in seen_ids:
                techniques.append(cur)
                seen_ids.add(tid)
    return techniques


def _cache_sidecar_path(stix_path: Path) -> Path:
    return stix_path.with_suffix(".localsoc-cache.json")


def _serialize_techniques(techniques: Sequence[MitreTechnique], source_mtime_ns: int) -> str:
    payload = {
        "source_mtime_ns": source_mtime_ns,
        "schema_version": 6,
        "techniques": [
            {
                "technique_id": t.technique_id,
                "name": t.name,
                "tactics": list(t.tactics),
                "description": t.description,
                "detection": t.detection,
                "mitigation": t.mitigation,
                "keywords": list(t.keywords),
                "platforms": list(t.platforms),
            }
            for t in techniques
        ],
    }
    return json.dumps(payload, ensure_ascii=False)


def _load_techniques_from_cache(
    cache_path: Path, expected_mtime_ns: int
) -> list[MitreTechnique] | None:
    if not cache_path.exists():
        return None
    try:
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        if (
            not isinstance(cached, Mapping)
            or cached.get("source_mtime_ns") != expected_mtime_ns
            or cached.get("schema_version") != 6
        ):
            return None
        items = cached.get("techniques")
        if not isinstance(items, list):
            return None
        return [
            MitreTechnique(
                technique_id=str(item["technique_id"]).upper(),
                name=str(item["name"]),
                tactics=tuple(str(t) for t in item.get("tactics", ())),
                description=str(item.get("description", "")),
                detection=str(item.get("detection", "")),
                mitigation=str(item.get("mitigation", "")),
                keywords=tuple(str(k) for k in item.get("keywords", ())),
                platforms=tuple(str(p) for p in item.get("platforms", ("Windows",))),
            )
            for item in items
            if isinstance(item, Mapping)
        ]
    except (OSError, json.JSONDecodeError, KeyError, TypeError):
        return None


@lru_cache(maxsize=4)
def _load_mitre_cached(resolved_path: str, mtime_ns: int) -> tuple[MitreTechnique, ...]:
    target = Path(resolved_path)
    if target == DEFAULT_MITRE_PATH.resolve():
        return tuple(_load_curated_index().values())

    # Fast, low-RAM (<5 MB) sidecar cache for large official STIX bundles (~55 MB).
    sidecar = _cache_sidecar_path(target)
    if target.stat().st_size > 1_000_000:
        from_cache = _load_techniques_from_cache(sidecar, mtime_ns)
        if from_cache is not None:
            return tuple(from_cache)

    with target.open("r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if isinstance(raw, Mapping) and raw.get("type") == "bundle":
        # Enrich multi-technique official STIX bundles with Windows/Linux telemetry keywords;
        # keep tiny synthetic test bundles untouched.
        enrich = len(raw.get("objects", ())) > 20
        parsed = _load_stix_bundle(raw, enrich_with_curated=enrich)
        if enrich and target.stat().st_size > 1_000_000:
            with contextlib.suppress(OSError):
                sidecar.write_text(_serialize_techniques(parsed, mtime_ns), encoding="utf-8")
        return tuple(parsed)
    if not isinstance(raw, list):
        raise ValueError(f"Unsupported MITRE ATT&CK file format: {target}")
    techniques: list[MitreTechnique] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        techniques.append(
            MitreTechnique(
                technique_id=str(item["technique_id"]).upper(),
                name=str(item["name"]),
                tactics=tuple(str(t) for t in item.get("tactics", ())),
                description=str(item.get("description", "")),
                detection=str(item.get("detection", "")),
                mitigation=str(item.get("mitigation", "")),
                keywords=tuple(str(k) for k in item.get("keywords", ())),
                platforms=tuple(str(p) for p in item.get("platforms", ("Windows",))),
            )
        )
    return tuple(techniques)


def load_mitre_techniques(path: Path | str | None = None) -> list[MitreTechnique]:
    """Load MITRE ATT&CK techniques from bundled JSON or official STIX bundle."""
    target = Path(path) if path is not None else DEFAULT_MITRE_PATH
    resolved = target.resolve()
    mtime_ns = resolved.stat().st_mtime_ns
    return list(_load_mitre_cached(str(resolved), mtime_ns))


class MitreBM25Retriever:
    """Pure-Python Okapi BM25 index over MITRE ATT&CK techniques."""

    def __init__(
        self,
        techniques: Sequence[MitreTechnique] | None = None,
        *,
        k1: float = 1.5,
        b: float = 0.75,
    ) -> None:
        self.techniques: tuple[MitreTechnique, ...] = (
            tuple(techniques) if techniques is not None else tuple(load_mitre_techniques())
        )
        self._by_id: dict[str, MitreTechnique] = {t.technique_id: t for t in self.techniques}
        self.k1 = k1
        self.b = b

        self._doc_freqs: list[Counter[str]] = []
        self._doc_lens: list[int] = []
        df: Counter[str] = Counter()

        for tech in self.techniques:
            # Repeat high-signal fields (ID, name, keywords) slightly to boost exact telemetry hits.
            doc_text = " ".join(
                [
                    tech.technique_id,
                    tech.name,
                    tech.name,
                    " ".join(tech.tactics),
                    " ".join(tech.keywords),
                    " ".join(tech.keywords),
                    tech.description,
                    tech.detection,
                ]
            )
            toks = tokenize_security_text(doc_text)
            counts = Counter(toks)
            self._doc_freqs.append(counts)
            self._doc_lens.append(len(toks))
            for term in counts:
                df[term] += 1

        n_docs = len(self.techniques)
        self._avgdl = (sum(self._doc_lens) / n_docs) if n_docs else 1.0
        self._idf: dict[str, float] = {
            term: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5))
            for term, freq in df.items()
        }

    def get(self, technique_id: str) -> MitreTechnique | None:
        return self._by_id.get(technique_id.strip().upper())

    def contains(self, technique_id: str) -> bool:
        return technique_id.strip().upper() in self._by_id

    def search(self, query: str, *, top_k: int = 5) -> list[MitreCandidate]:
        """Return the top-K MITRE ATT&CK candidate techniques ranked by BM25 score."""
        q_tokens = tokenize_security_text(query)
        if not q_tokens or not self.techniques:
            return []

        q_counts = Counter(q_tokens)
        scored: list[tuple[float, MitreTechnique]] = []

        for idx, tech in enumerate(self.techniques):
            doc_tf = self._doc_freqs[idx]
            dl = self._doc_lens[idx]
            score = 0.0
            for term, q_mult in q_counts.items():
                tf = doc_tf.get(term, 0)
                if tf == 0:
                    continue
                idf = self._idf.get(term, 0.0)
                denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / self._avgdl))
                score += idf * ((tf * (self.k1 + 1.0)) / denom) * min(q_mult, 3)
            if score > 0.0:
                scored.append((score, tech))

        scored.sort(key=lambda item: (-item[0], item[1].technique_id))
        return [
            MitreCandidate(technique=tech, score=score, rank=rank)
            for rank, (score, tech) in enumerate(scored[: max(1, top_k)], start=1)
        ]
