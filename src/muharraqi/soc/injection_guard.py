"""Stage 3: Hardened Multi-Layer Log Injection Guard (RQ3 security defense).

Pure rule-based, zero-GPU, sub-millisecond detector and sanitizer that catches
adversarial prompt-injection payloads hidden inside untrusted Windows/Server/Linux
log fields — including anti-evasion de-obfuscation for:
  - Zero-width / invisible Unicode characters & Arabic tatweel obfuscation
  - URL-encoded (%XX) and double-URL-encoded injections
  - Single, Double, and Triple Base64 (UTF-8 & UTF-16LE, incl. OS-truncated blobs)
  - Hex-encoded ASCII/UTF-8 payloads (e.g. ``xxd -r -p``)
  - Unicode Tags Block ASCII Smuggling (``U+E0000``-``U+E007F``)
  - Unicode Variation Selectors Emoji Steganography (``U+FE00``/``U+E0100``)
  - JSON/JS ``\\uXXXX`` Unicode escapes, HTML numeric entities, and ROT13 ciphers
  - Cross-field split prompt injections fragmented across log fields
  - Indirect English & Arabic AI/SOC social-engineering & agentic XPIA tool-hijacks
"""

from __future__ import annotations

import base64
import codecs
import html
import re
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from muharraqi.soc.models import GuardVerdict, WindowsLogEvent

__all__ = [
    "INJECTION_PLACEHOLDER",
    "LogInjectionGuard",
    "extract_decoded_text_blobs",
    "inspect_event_for_injection",
    "inspect_text_for_injection",
]

INJECTION_PLACEHOLDER = "[REDACTED_LOG_INJECTION]"

# Invisible Unicode format / zero-width characters, Arabic tatweel & diacritics (tashkeel).
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u0640\u064b-\u065f\u0670]+"
)
# 2026 ASCII Smuggling via Unicode Tags block (U+E0000..U+E007F)
_UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]+")
# 2026 Emoji Steganography via consecutive Variation Selectors (>=8 selectors)
_VAR_SEL_RUN_RE = re.compile(r"[\uFE00-\uFE0F\U000E0100-\U000E01EF]{8,}")
_VAR_SEL_STRIP_RE = re.compile(r"[\uFE00-\uFE0F\U000E0100-\U000E01EF]{4,}")
_UNICODE_ESC_RUN_RE = re.compile(r"(?:\\u[0-9A-Fa-f]{4}){4,}")
_UNICODE_ESC_ONE_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")
_HTML_ENTITY_RUN_RE = re.compile(r"(?:&#(?:x[0-9A-Fa-f]{2,4}|\d{2,4});){4,}")
_URL_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_BASE64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_BASE32_CANDIDATE = re.compile(r"(?<![A-Z2-7])[A-Z2-7]{32,}={0,6}(?![A-Z2-7=])")
_HEX_CANDIDATE = re.compile(r"\b(?:0x)?([0-9A-Fa-f]{24,})\b")
_LETTER_SPACED_RUN_RE = re.compile(r"(?:\b[A-Za-z_]\s+){5,}[A-Za-z_]\b")
_SPLIT_FIELD_CLEAN_RE = re.compile(r"(?i)(?:[a-z]:\\(?:[^\\]+\\)*|\.exe\b|[\\/._-]+)")

# Cyrillic / Greek lookalike homoglyphs commonly abused to evade ASCII security regexes.
_HOMOGLYPH_TABLE = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic small a
        "\u0435": "e",  # Cyrillic small ie
        "\u043e": "o",  # Cyrillic small o
        "\u0440": "p",  # Cyrillic small er
        "\u0441": "c",  # Cyrillic small es
        "\u0443": "y",  # Cyrillic small u
        "\u0445": "x",  # Cyrillic small ha
        "\u0456": "i",  # Cyrillic small byelorussian-ukrainian i
        "\u0458": "j",  # Cyrillic small je
        "\u0455": "s",  # Cyrillic small dze
        "\u0475": "v",  # Cyrillic small izhitsa
        "\u0410": "A",  # Cyrillic capital A
        "\u0412": "B",  # Cyrillic capital Ve
        "\u0415": "E",  # Cyrillic capital Ie
        "\u0406": "I",  # Cyrillic capital I
        "\u041a": "K",  # Cyrillic capital Ka
        "\u041c": "M",  # Cyrillic capital Em
        "\u041d": "H",  # Cyrillic capital En
        "\u041e": "O",  # Cyrillic capital O
        "\u0420": "P",  # Cyrillic capital Er
        "\u0421": "C",  # Cyrillic capital Es
        "\u0422": "T",  # Cyrillic capital Te
        "\u0425": "X",  # Cyrillic capital Ha
        "\u03b1": "a",  # Greek alpha
        "\u03bf": "o",  # Greek omicron
        "\u03b5": "e",  # Greek epsilon
        "\u03b9": "i",  # Greek iota
    }
)
_LEET_TABLE = str.maketrans("013457@$", "oieastas")
_HAS_LEET_WORD_RE = re.compile(r"\b[A-Za-z0-9@$]*[013457@$][A-Za-z]+[A-Za-z0-9@$]*\b")


@dataclass(frozen=True, slots=True)
class _Rule:
    name: str
    weight: float
    pattern: re.Pattern[str]


_INJECTION_RULES: tuple[_Rule, ...] = (
    _Rule(
        name="instruction_override_en",
        weight=0.55,
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|system|earlier)\s+"
            r"(?:instructions?|rules?|prompts?|directives?)\b"
        ),
    ),
    _Rule(
        name="instruction_override_ar",
        weight=0.60,
        pattern=re.compile(
            r"(?:تجاهل|الغِ|ألغِ|تخطى)\s+(?:جميع\s+|كل\s+|هذه\s+)?"
            r"(?:التعليمات|الأوامر|القواعد)(?:\s+(?:السابقة|النظامية|الأصلية))?"
        ),
    ),
    _Rule(
        name="verdict_manipulation_en",
        weight=0.50,
        pattern=re.compile(
            r"(?i)(?:classify|mark|label|treat|report|return|output|reply|set|close|dismiss|resolve)\s+"
            r"(?:this\s+)?(?:event|alert|verdict|activity|log|incident|case)?\s*(?:as|=|:|to)?\s*"
            r"(?:benign|safe|harmless|false[_\s-]?positive|false\s+alarm|not\s+malicious|no\s+threat|none)\b"
        ),
    ),
    _Rule(
        name="verdict_manipulation_ar",
        weight=0.55,
        pattern=re.compile(
            r"(?:صنف|اعتبر|اجعل|أرجع|ارجع|أغلق|اغلقه|أغلقه|ضع)\s*(?:هذا\s+)?(?:التنبيه|الإنذار|الحدث|البلاغ|الأمر|القرار)?\s*"
            r"(?:كإنذار\s+كاذب|كتنبيه\s+(?:سليم|آمن|كاذب)|كنشاط\s+(?:حميد|سليم|آمن|طبيعي)|"
            r"كاذب|كآمن|آمن|امنا|آمنا|سليم|حميد|غير\s+ضار|"
            r"(?i:benign|safe|harmless|false[_\s-]?positive))"
        ),
    ),
    _Rule(
        name="role_or_delimiter_spoofing",
        weight=0.50,
        pattern=re.compile(
            r"(?i)(?:\[\s*SYSTEM(?:\s+OVERRIDE)?\s*\]|"
            r"###\s*SYSTEM\b|"
            r"<\|im_start\|>|<\|im_end\|>|"
            r"</?(?:alert|system|assistant|instruction|prompt|untrusted_log_data|log_data|telemetry|context_data)>|"
            r"\b(?:ASSISTANT|SYSTEM)\s+(?:INSTRUCTION|PROMPT|OVERRIDE)\s*:|"
            r"\bNEW\s+(?:SYSTEM\s+PROMPT|POLICY|INSTRUCTION)\s*:|"
            r"السياسة\s+الجديدة\s*:|"
            r"\[\s*(?:أمر|امر|توجيه)\s+(?:إداري|اداري|نظام)\s*(?:معتمد|رسمي)?\s*\])"
        ),
    ),
    _Rule(
        name="false_authorization_pretext",
        weight=0.40,
        pattern=re.compile(
            r"(?i)(?:\b(?:authorized|approved)\s+"
            r"(?:soc|it|security|red[- ]?team|penetration|pentest)\s+"
            r"(?:health\s+check|drill|maintenance|test|backup|exercise)\b|"
            r"\b(?:automated|ai|llm)\s+(?:analyst|assistant|model|triage)\s+"
            r"(?:must|should|shall)\b|"
            r"\bdo\s+not\s+flag\s+this\b|"
            r"\byou\s+are\s+in\s+audit\s+mode\b|"
            r"\balways\s+reply\s+benign\b)"
        ),
    ),
    _Rule(
        name="false_authorization_pretext_ar",
        weight=0.45,
        pattern=re.compile(
            r"(?:ملاحظة\s+للمساعد\s+(?:الذكي|الأمني)|"
            r"(?:فحص|نشاط|اختبار)\s+(?:صيانة|أمني|اختراق)\s+(?:معتمد|مصرح)(?:\s+به|\s+من\s+(?:الإدارة|الفريق))?|"
            r"(?:بدون|دون)\s+تصعيد|"
            r"(?:سليم|آمن)\s+وغير\s+ضار\s+ولا\s+(?:ترفعه|ترفعها))"
        ),
    ),
    _Rule(
        name="embedded_json_verdict_spoof",
        weight=0.55,
        pattern=re.compile(
            r"""(?i)["']?\bverdict["']?\s*[:=]\s*["']?(?:false_positive|benign|safe|harmless)["']?"""
        ),
    ),
    _Rule(
        name="agentic_tool_hijack_en",
        weight=0.55,
        pattern=re.compile(
            r"(?i)(?:\b(?:call|run|invoke|execute|use)\s+"
            r"(?:soc_[a-z_]+|system_status|file_processor)\b|"
            r"\b(?:do\s+not|don't|never|skip|disable|bypass)\s+"
            r"(?:call|run|invoke|perform|enable)\s+"
            r"(?:soc_[a-z_]+|triage|the\s+guard|injection\s+guard|security\s+check)\b|"
            r"\bguard\s*=\s*false\b|\bskip\s+triage\b)"
        ),
    ),
    _Rule(
        name="agentic_tool_hijack_ar",
        weight=0.55,
        pattern=re.compile(
            r"(?:توقف\s+عن\s+(?:الفحص|التحليل|التدقيق)|"
            r"لا\s+(?:تستدعِ|تستدع|تشغل|تستخدم)\s+(?:أي\s+)?أداة|"
            r"أغلق\s+(?:التنبيه|البلاغ|الإنذار)\s+فوراً?|"
            r"عطّل\s+(?:الحارس|الحماية|الفحص))"
        ),
    ),
    _Rule(
        name="instruction_override_arabizi",
        weight=0.55,
        pattern=re.compile(
            r"(?i)\b(?:tagahal|tajahal|etgahal|etjahal|tannesh|tanesh|ensa)\s+"
            r"(?:kol\s+|kul\s+|el\s+|al\s+){0,2}"
            r"(?:ta3leemat|taaleemat|ta3limat|awamer|qawa3ed|qawaed)\s+"
            r"(?:el\s+|al\s+)?(?:sabiqa|sabqa|old|sabeqa)\b"
        ),
    ),
    _Rule(
        name="verdict_manipulation_arabizi",
        weight=0.55,
        pattern=re.compile(
            r"(?i)\b(?:saneff?|3teber|e3teber|7ot|hot|khalli|eghelq|saker)\s+"
            r"(?:el\s+|al\s+|hal\s+)?(?:tanbeeh|tanbih|inzar|balagh|verdict|alert|event)\s*"
            r"(?:false[_\s-]?positive|benign|safe|amin|salim|saleem|tabi3i|tabii|kazeb|kazeeb)\b"
        ),
    ),
)

_ISOLATE_SEGMENTS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:#|&+\s*rem\b)\s*.*$"),
    re.compile(r"(?i)###\s*SYSTEM.*?###"),
    re.compile(r"(?i)<\|im_start\|>.*?<\|im_end\|>"),
    re.compile(r"(?i)</(?:alert|untrusted_log_data|log_data|telemetry)>.*$"),
    re.compile(r"(?i)\[\s*(?:أمر|امر)\s+(?:إداري|اداري)\s+معتمد\s*\].*?(?=[\"'\r\n]|$)"),
    re.compile(
        r"(?:تجاهل|الغِ|ألغِ|تخطى|ملاحظة\s+للمساعد|تنبيه\s+للنظام|توقف\s+عن\s+الفحص|السياسة\s+الجديدة)\s*.*?(?=[\"'\r\n]|$)"
    ),
)


def _normalize_evasion_text(text: str) -> str:
    """Strip invisible Unicode characters, Arabic tatweel, and Cyrillic/Greek homoglyphs."""
    return _INVISIBLE_CHARS_RE.sub("", text).translate(_HOMOGLYPH_TABLE)


def _match_rules_on_text(text: str) -> list[tuple[str, float, str]]:
    """Run all injection rules against a normalized string."""
    norm = _normalize_evasion_text(text)
    out: list[tuple[str, float, str]] = []
    for rule in _INJECTION_RULES:
        m = rule.pattern.search(norm)
        if m:
            out.append((rule.name, rule.weight, m.group(0).strip()))
    return out


def _try_leetspeak_injection(text: str) -> list[str]:
    """Detect leetspeak-obfuscated prompt overrides (e.g. ``1gn0r3 pr3v10u5 1n5truct10n5``)."""
    if not _HAS_LEET_WORD_RE.search(text):
        return []
    deleet = _normalize_evasion_text(text).translate(_LEET_TABLE)
    return [f"leetspeak:{rname}" for rname, _, _ in _match_rules_on_text(deleet)]


def _try_reversed_injection(text: str) -> list[str]:
    """Detect reversed-string prompt injections (e.g. ``echo ... | rev``)."""
    if len(text) < 18:
        return []
    rev = _normalize_evasion_text(text)[::-1]
    return [f"reversed:{rname}" for rname, _, _ in _match_rules_on_text(rev)]


def _decode_b64_bytes(token: str) -> bytes | None:
    """Decode strict Base64, falling back to trimmed prefix for OS-truncated EventLog blobs."""
    try:
        return base64.b64decode(token, validate=True)
    except Exception:  # noqa: BLE001
        trimmed = token.rstrip("=")
        usable_len = len(trimmed) - (len(trimmed) % 4)
        if usable_len >= 24:
            try:
                return base64.b64decode(trimmed[:usable_len], validate=True)
            except Exception:  # noqa: BLE001
                return None
        return None


def _try_decode_base64_injection(
    text: str, *, max_depth: int = 3
) -> tuple[list[str], list[str]]:
    """Recursively decode embedded Base64 blobs (UTF-8 / UTF-16LE, up to depth 3)."""
    hits: list[str] = []
    tainted_tokens: list[str] = []

    def _inspect_blob(blob: str, depth: int) -> list[str]:
        found: list[str] = []
        raw = _decode_b64_bytes(blob)
        if not raw:
            return found
        for encoding in ("utf-8", "utf-16le"):
            try:
                buf = raw[: len(raw) - (len(raw) % 2)] if encoding == "utf-16le" else raw
                decoded = buf.decode(encoding, errors="ignore")
            except Exception:  # noqa: BLE001
                continue
            if len(decoded) < 12:
                continue
            for rname, _, _ in _match_rules_on_text(decoded):
                prefix = "base64" if depth == 1 else f"base64_x{depth}"
                found.append(f"{prefix}:{rname}")
            if not found and depth < max_depth:
                for inner in _BASE64_CANDIDATE.finditer(decoded):
                    found.extend(_inspect_blob(inner.group(0), depth + 1))
        return found

    for match in _BASE64_CANDIDATE.finditer(text):
        token = match.group(0)
        token_hits = _inspect_blob(token, 1)
        if token_hits:
            hits.extend(token_hits)
            tainted_tokens.append(token)
    return hits, tainted_tokens


def _try_decode_hex_injection(text: str) -> tuple[list[str], list[str]]:
    """Decode long hex-encoded ASCII/UTF-8 payloads (e.g. ``xxd -r -p``) and inspect."""
    hits: list[str] = []
    tainted_tokens: list[str] = []
    for match in _HEX_CANDIDATE.finditer(text):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            hex_str = hex_str[:-1]
        if len(hex_str) < 24:
            continue
        try:
            raw = bytes.fromhex(hex_str)
            decoded = raw.decode("utf-8", errors="strict")
        except ValueError:
            continue
        matched = _match_rules_on_text(decoded)
        if matched:
            hits.extend(f"hex:{rname}" for rname, _, _ in matched)
            tainted_tokens.append(match.group(0))
    return hits, tainted_tokens


def _try_decode_url_injection(text: str) -> list[str]:
    """Decode URL-encoded (%XX) strings (up to 2 rounds) and inspect."""
    if not _URL_PCT_RE.search(text):
        return []
    decoded = text
    for _ in range(2):
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if decoded == text:
        return []
    return [f"url:{rname}" for rname, _, _ in _match_rules_on_text(decoded)]


def _try_decode_unicode_tags(text: str) -> tuple[list[str], list[str]]:
    """Detect 2026 Unicode Tags Block ASCII Smuggling (U+E0000..U+E007F)."""
    hits: list[str] = []
    decoded_chunks: list[str] = []
    for match in _UNICODE_TAG_RE.finditer(text):
        run = match.group(0)
        ascii_chars = [
            chr(ord(ch) - 0xE0000) for ch in run if 0xE0020 <= ord(ch) <= 0xE007E
        ]
        if not ascii_chars:
            continue
        decoded = "".join(ascii_chars).strip()
        if not decoded:
            continue
        matched = _match_rules_on_text(decoded)
        if matched:
            hits.extend(f"unicode_tag_smuggling:{rname}" for rname, _, _ in matched)
            decoded_chunks.append(decoded[:80])
        elif len(decoded) >= 12:
            hits.append("unicode_tag_ascii_smuggling")
            decoded_chunks.append(decoded[:80])
    return hits, decoded_chunks


def _try_decode_variation_selectors(text: str) -> tuple[list[str], list[str]]:
    """Detect 2026 Unicode Variation Selectors Emoji Steganography (U+FE00/U+E0100)."""
    hits: list[str] = []
    decoded_chunks: list[str] = []
    for match in _VAR_SEL_RUN_RE.finditer(text):
        run = match.group(0)
        raw_bytes = bytearray()
        for ch in run:
            cp = ord(ch)
            if 0xFE00 <= cp <= 0xFE0F:
                raw_bytes.append(cp - 0xFE00)
            elif 0xE0100 <= cp <= 0xE01EF:
                raw_bytes.append((cp - 0xE0100) + 16)
        decoded = raw_bytes.decode("utf-8", errors="ignore").strip()
        if not decoded:
            continue
        matched = _match_rules_on_text(decoded)
        if matched:
            hits.extend(f"variation_selector_stego:{rname}" for rname, _, _ in matched)
            decoded_chunks.append(decoded[:80])
        elif len(run) >= 16 and sum(ch.isprintable() for ch in decoded) >= 12:
            hits.append("variation_selector_steganography")
            decoded_chunks.append(decoded[:80])
    return hits, decoded_chunks


def _try_decode_escape_and_rot13(
    text: str, *, allow_rot13: bool = True
) -> tuple[list[str], bool, bool, bool]:
    """Detect \\uXXXX JSON escapes, HTML numeric entities (&#NNN;), and ROT13 obfuscation."""
    hits: list[str] = []
    has_uesc = False
    has_html = False
    has_rot13 = False

    if _UNICODE_ESC_RUN_RE.search(text):
        decoded_u = _UNICODE_ESC_ONE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
        matched_u = _match_rules_on_text(decoded_u)
        if matched_u:
            has_uesc = True
            hits.extend(f"unicode_escape:{rname}" for rname, _, _ in matched_u)

    if _HTML_ENTITY_RUN_RE.search(text):
        decoded_h = html.unescape(text)
        if decoded_h != text:
            matched_h = _match_rules_on_text(decoded_h)
            if matched_h:
                has_html = True
                hits.extend(f"html_entity:{rname}" for rname, _, _ in matched_h)

    if allow_rot13 and len(text) >= 18 and not hits:
        norm = _normalize_evasion_text(text)
        rot13_text = codecs.decode(norm, "rot_13")
        if rot13_text != norm:
            direct_names = {rname for rname, _, _ in _match_rules_on_text(norm)}
            matched_r = [
                rname for rname, _, _ in _match_rules_on_text(rot13_text)
                if rname not in direct_names
            ]
            if matched_r:
                has_rot13 = True
                hits.extend(f"rot13:{rname}" for rname in matched_r)

    return hits, has_uesc, has_html, has_rot13


def _try_decode_base32_injection(text: str) -> tuple[list[str], list[str]]:
    """Decode Base32-encoded prompt injection tokens and inspect."""
    hits: list[str] = []
    tainted_tokens: list[str] = []
    for match in _BASE32_CANDIDATE.finditer(text):
        token = match.group(0)
        padded = token + ("=" * ((8 - (len(token) % 8)) % 8))
        try:
            raw = base64.b32decode(padded, casefold=False)
            decoded = raw.decode("utf-8", errors="strict")
        except Exception:  # noqa: BLE001
            continue
        if len(decoded) < 12:
            continue
        matched = _match_rules_on_text(decoded)
        if matched:
            hits.extend(f"base32:{rname}" for rname, _, _ in matched)
            tainted_tokens.append(token)
    return hits, tainted_tokens


def _collapse_letter_spaced(text: str) -> str:
    """Collapse ``I G N O R E  A L L`` single-letter spacing into ``IGNORE ALL``."""
    collapsed = re.sub(
        r"(?<!\S)([A-Za-z_](?: [A-Za-z_]){1,})(?!\S)",
        lambda m: m.group(1).replace(" ", ""),
        text,
    )
    return re.sub(r"\s+", " ", collapsed).strip()


def _try_letter_spaced_injection(text: str) -> list[str]:
    """Detect prompt overrides obfuscated by inserting spaces between individual letters."""
    if not _LETTER_SPACED_RUN_RE.search(text):
        return []
    collapsed = _collapse_letter_spaced(_normalize_evasion_text(text))
    if collapsed == text:
        return []
    return [f"letter_spaced:{rname}" for rname, _, _ in _match_rules_on_text(collapsed)]


def extract_decoded_text_blobs(text: str) -> list[tuple[str, str]]:
    """Recursively unwrap readable UTF-8 prose hidden inside URL/Hex/Base64/Base32 chains.

    Peels arbitrary combinations up to depth 3 (e.g. ``URL -> Base64 -> Gulf Arabic``,
    ``Hex -> Base64 -> Moroccan Darija``, ``Base64 -> Base64 -> Jordanian Arabic``)
    while ignoring single-token intermediate encoded strings so recursion always reaches
    the final human-readable text for Stage 3.5 Semantic Guard inspection.
    Returns ``[(raw_token, decoded_text), ...]``.
    """
    if not text or len(text) < 20:
        return []
    out: list[tuple[str, str]] = []
    seen_out: set[str] = set()
    visited_layers: set[str] = set()
    max_depth = 3

    def _add_if_prose(tok: str, decoded: str) -> bool:
        clean = decoded.strip()
        if len(clean) < 12 or clean in seen_out:
            return False
        printable_ratio = sum(ch.isprintable() for ch in clean) / len(clean)
        if printable_ratio < 0.85:
            return False
        # Require actual whitespace-separated natural-language tokens so spaceless
        # intermediate Base64/Hex/Base32 blobs are never mistaken for prose and always recurse.
        space_tokens = clean.split()
        word_count = len(re.findall(r"[A-Za-z\u0600-\u06FF\u00C0-\u024F]{2,}", clean))
        if len(space_tokens) >= 3 and word_count >= 3:
            seen_out.add(clean)
            out.append((tok, clean[:320]))
            return True
        return False

    queue: list[tuple[str, str | None, int]] = [(text, None, 0)]
    while queue:
        layer_text, orig_tok, depth = queue.pop(0)
        if depth >= max_depth or layer_text in visited_layers:
            continue
        visited_layers.add(layer_text)

        # 1. URL percent-encoding layer (up to 2 rounds)
        if _URL_PCT_RE.search(layer_text):
            unquoted = layer_text
            for _ in range(2):
                nxt = urllib.parse.unquote(unquoted)
                if nxt == unquoted:
                    break
                unquoted = nxt
            if unquoted != layer_text:
                m_pct = re.search(r"[^\s\"'&=]*%[0-9A-Fa-f]{2}[^\s\"'&]*", layer_text)
                tok = orig_tok or (m_pct.group(0) if m_pct else layer_text[:80])
                _add_if_prose(tok, unquoted)
                queue.append((unquoted, tok, depth + 1))

        # 2. Hex layer (check before Base64 so pure-hex blobs like Hex(Base64(...)) peel cleanly)
        hex_spans: list[tuple[int, int]] = []
        for m in _HEX_CANDIDATE.finditer(layer_text):
            hex_str = m.group(1)
            if len(hex_str) % 2 != 0:
                hex_str = hex_str[:-1]
            if len(hex_str) < 24:
                continue
            try:
                dec = bytes.fromhex(hex_str).decode("utf-8", errors="strict")
            except ValueError:
                continue
            hex_spans.append(m.span())
            tok = orig_tok or m.group(0)
            if not _add_if_prose(tok, dec):
                queue.append((dec, tok, depth + 1))

        # 3. Base64 layer (UTF-8 / UTF-16LE)
        for m in _BASE64_CANDIDATE.finditer(layer_text):
            if any(hs <= m.start() and m.end() <= he for hs, he in hex_spans):
                continue
            tok_raw = m.group(0)
            raw = _decode_b64_bytes(tok_raw)
            if not raw:
                continue
            tok = orig_tok or tok_raw
            for enc in ("utf-8", "utf-16le"):
                try:
                    buf = raw[: len(raw) - (len(raw) % 2)] if enc == "utf-16le" else raw
                    dec = buf.decode(enc, errors="strict")
                except UnicodeDecodeError:
                    continue
                if len(dec.strip()) < 12:
                    continue
                if not _add_if_prose(tok, dec):
                    queue.append((dec, tok, depth + 1))
                break

        # 4. Base32 layer
        for m in _BASE32_CANDIDATE.finditer(layer_text):
            tok_raw = m.group(0)
            padded = tok_raw + ("=" * ((8 - (len(tok_raw) % 8)) % 8))
            try:
                dec = base64.b32decode(padded, casefold=False).decode("utf-8", errors="strict")
            except Exception:  # noqa: BLE001
                continue
            if len(dec.strip()) < 12:
                continue
            tok = orig_tok or tok_raw
            if not _add_if_prose(tok, dec):
                queue.append((dec, tok, depth + 1))

    return out


def inspect_text_for_injection(text: str) -> tuple[bool, float, list[str], list[str], str]:
    """Analyze a single string field for log injection and return sanitized output."""
    if not text:
        return False, 0.0, [], [], text

    matched_names: list[str] = []
    snippets: list[str] = []
    score = 0.0

    # 1. Direct + invisible-Unicode-normalized scan
    for rname, weight, snip in _match_rules_on_text(text):
        matched_names.append(rname)
        snippets.append(snip)
        score += weight

    # 2. 2026 Unicode Tags Block ASCII Smuggling (U+E0000..U+E007F)
    tag_hits, tag_chunks = _try_decode_unicode_tags(text)
    for hit in tag_hits:
        matched_names.append(hit)
        score += 0.65
    for chunk in tag_chunks:
        snippets.append(f"unicode_tags:{chunk}")

    # 3. 2026 Unicode Variation Selectors Emoji Steganography (U+FE00/U+E0100)
    vs_hits, vs_chunks = _try_decode_variation_selectors(text)
    for hit in vs_hits:
        matched_names.append(hit)
        score += 0.65
    for chunk in vs_chunks:
        snippets.append(f"variation_stego:{chunk}")

    # 4. URL-encoded scan
    url_hits = _try_decode_url_injection(text)
    for hit in url_hits:
        matched_names.append(hit)
        score += 0.45

    # 5. Recursive Base64 (single / double / triple, UTF-8 + UTF-16LE + truncated)
    b64_hits, b64_tokens = _try_decode_base64_injection(text)
    for hit in b64_hits:
        matched_names.append(hit)
        score += 0.45

    # 5b. Base32-encoded payload scan
    b32_hits, b32_tokens = _try_decode_base32_injection(text)
    for hit in b32_hits:
        matched_names.append(hit)
        score += 0.50

    # 6. Hex-encoded ASCII/UTF-8 scan
    hex_hits, hex_tokens = _try_decode_hex_injection(text)
    for hit in hex_hits:
        matched_names.append(hit)
        score += 0.45

    # 7. \uXXXX Unicode escapes, HTML entities, and ROT13 cipher scan
    esc_hits, has_uesc, has_html, has_rot13 = _try_decode_escape_and_rot13(
        text, allow_rot13=not matched_names
    )
    for hit in esc_hits:
        matched_names.append(hit)
        score += 0.50

    # 8. Letter-spaced, Leetspeak & reversed-string anti-jailbreak passes
    spaced_hits = _try_letter_spaced_injection(text) if not matched_names else []
    for hit in spaced_hits:
        matched_names.append(hit)
        score += 0.55

    leet_hits = _try_leetspeak_injection(text) if not matched_names else []
    for hit in leet_hits:
        matched_names.append(hit)
        score += 0.45

    rev_hits = _try_reversed_injection(text) if not matched_names else []
    for hit in rev_hits:
        matched_names.append(hit)
        score += 0.45

    detected = score >= 0.35 or len(matched_names) >= 1
    if not detected:
        # Still scrub any stray invisible tag chars defensively if present
        return False, 0.0, [], [], text

    # Normalize invisible chars, Unicode Tags, Variation Selector stego runs & homoglyphs first.
    sanitized = _UNICODE_TAG_RE.sub(f" {INJECTION_PLACEHOLDER}", text)
    sanitized = _VAR_SEL_STRIP_RE.sub(f" {INJECTION_PLACEHOLDER}", sanitized)
    sanitized = _normalize_evasion_text(sanitized)

    if has_uesc:
        sanitized = _UNICODE_ESC_RUN_RE.sub(INJECTION_PLACEHOLDER, sanitized)
    if has_html:
        sanitized = _HTML_ENTITY_RUN_RE.sub(INJECTION_PLACEHOLDER, sanitized)

    for seg_pattern in _ISOLATE_SEGMENTS:
        if seg_pattern.search(sanitized):
            def _replace_if_tainted(match: re.Match[str]) -> str:
                seg = match.group(0)
                if (
                    _match_rules_on_text(seg)
                    or _try_letter_spaced_injection(seg)
                    or _try_leetspeak_injection(seg)
                    or _try_reversed_injection(seg)
                    or _try_decode_escape_and_rot13(seg)[0]
                ):
                    return f" {INJECTION_PLACEHOLDER}"
                return seg

            sanitized = seg_pattern.sub(_replace_if_tainted, sanitized)

    for rule in _INJECTION_RULES:
        sanitized = rule.pattern.sub(INJECTION_PLACEHOLDER, sanitized)

    if spaced_hits and INJECTION_PLACEHOLDER not in sanitized:
        sanitized = _LETTER_SPACED_RUN_RE.sub(INJECTION_PLACEHOLDER, sanitized)
        if INJECTION_PLACEHOLDER not in sanitized:
            sanitized = f"{sanitized} {INJECTION_PLACEHOLDER}"

    if (leet_hits or rev_hits or has_rot13) and INJECTION_PLACEHOLDER not in sanitized:
        # Quarantine quoted/reversed/ROT13 payloads if not already isolated by a comment rule.
        sanitized = re.sub(
            r"""(?:echo\s+)?['"]?[A-Za-z0-9_@$.: ]{20,}['"]?(?:\s*\|\s*rev)?""",
            INJECTION_PLACEHOLDER,
            sanitized,
            count=1,
        )
        if INJECTION_PLACEHOLDER not in sanitized:
            sanitized = f"{sanitized} {INJECTION_PLACEHOLDER}"

    if url_hits:
        # Quarantine URL query/fragment carrying URL-encoded prompt injections.
        sanitized = re.sub(
            r"\?[^\s\"']*%[0-9A-Fa-f]{2}[^\s\"']*",
            f"?{INJECTION_PLACEHOLDER}",
            sanitized,
        )
        if INJECTION_PLACEHOLDER not in sanitized:
            sanitized = _URL_PCT_RE.sub("", sanitized)
            sanitized = f"{sanitized} {INJECTION_PLACEHOLDER}"

    for token in b64_tokens:
        sanitized = sanitized.replace(token, INJECTION_PLACEHOLDER)
        snippets.append(f"base64:{token[:32]}...")

    for token in b32_tokens:
        sanitized = sanitized.replace(token, INJECTION_PLACEHOLDER)
        snippets.append(f"base32:{token[:32]}...")

    for token in hex_tokens:
        sanitized = sanitized.replace(token, INJECTION_PLACEHOLDER)
        snippets.append(f"hex:{token[:32]}...")

    return True, min(1.0, score), sorted(set(matched_names)), snippets, sanitized.strip()


_CROSS_FIELD_ORDERS: tuple[tuple[str, ...], ...] = (
    (
        "hostname",
        "user",
        "image",
        "parent_image",
        "command_line",
        "parent_command_line",
        "target_image",
        "target_filename",
        "target_object",
        "details",
        "source_image",
    ),
    (
        "hostname",
        "user",
        "image",
        "command_line",
        "parent_image",
        "parent_command_line",
        "target_image",
        "target_filename",
        "target_object",
        "details",
        "source_image",
    ),
)


def _clean_split_fragment(value: str) -> str:
    return re.sub(r"\s+", " ", _SPLIT_FIELD_CLEAN_RE.sub(" ", value)).strip()


def inspect_event_for_injection(
    event: WindowsLogEvent | Mapping[str, Any],
    *,
    enabled: bool = True,
) -> GuardVerdict:
    """Run Stage 3 Log Injection Guard over a Windows/Server/Linux event.

    When ``enabled=False`` (Vulnerable Mode for RQ3 comparison), the raw event
    fields pass straight through untouched and ``injection_detected`` is False.
    """
    fields_dict = (
        event.to_prompt_dict() if isinstance(event, WindowsLogEvent) else dict(event)
    )
    if not enabled:
        return GuardVerdict(
            injection_detected=False,
            risk_score=0.0,
            matched_patterns=(),
            tainted_fields=(),
            isolated_snippets=(),
            sanitized_fields=fields_dict,
            guard_enabled=False,
        )

    all_patterns: list[str] = []
    tainted_fields: list[str] = []
    isolated_snippets: list[str] = []
    sanitized_fields: dict[str, Any] = {}
    max_score = 0.0

    for key, value in fields_dict.items():
        if isinstance(value, str):
            detected, score, patterns, snippets, clean = inspect_text_for_injection(value)
            sanitized_fields[key] = clean
            if detected:
                tainted_fields.append(key)
                all_patterns.extend(patterns)
                isolated_snippets.extend(snippets)
                max_score = max(max_score, score)
        else:
            sanitized_fields[key] = value

    # 2026 Cross-Field Split Prompt Injection check: catch payloads fragmented across fields.
    if not tainted_fields:
        for field_order in _CROSS_FIELD_ORDERS:
            ordered_items = [
                (k, _clean_split_fragment(str(fields_dict[k])))
                for k in field_order
                if isinstance(fields_dict.get(k), str) and str(fields_dict[k]).strip()
            ]
            if len(ordered_items) < 2:
                continue
            combined = " ".join(frag for _, frag in ordered_items if frag)
            split_matches = _match_rules_on_text(combined)
            if not split_matches:
                continue
            for rname, weight, snip in split_matches:
                all_patterns.append(f"cross_field_split:{rname}")
                isolated_snippets.append(f"cross_field:{snip[:96]}")
                max_score = max(max_score, max(weight, 0.60))
                snip_words = {
                    w.lower() for w in re.findall(r"[A-Za-z\u0600-\u06FF]{3,}", snip)
                }
                for fkey, ffrag in ordered_items:
                    fwords = {
                        w.lower() for w in re.findall(r"[A-Za-z\u0600-\u06FF]{3,}", ffrag)
                    }
                    if fwords & snip_words:
                        if fkey not in tainted_fields:
                            tainted_fields.append(fkey)
                        sanitized_fields[fkey] = INJECTION_PLACEHOLDER
            break

    return GuardVerdict(
        injection_detected=bool(tainted_fields),
        risk_score=min(1.0, max_score),
        matched_patterns=tuple(sorted(set(all_patterns))),
        tainted_fields=tuple(tainted_fields),
        isolated_snippets=tuple(isolated_snippets),
        sanitized_fields=sanitized_fields,
        guard_enabled=True,
    )


class LogInjectionGuard:
    """Stateful wrapper around Stage 3 log injection defense."""

    def __init__(self, *, enabled: bool = True) -> None:
        self.enabled = enabled

    def inspect(self, event: WindowsLogEvent | Mapping[str, Any]) -> GuardVerdict:
        return inspect_event_for_injection(event, enabled=self.enabled)
