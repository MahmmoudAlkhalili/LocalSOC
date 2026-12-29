"""Stage 2.5: Zero-Signature Behavioral Anomaly Engine (LocalSOC v2 Brain).

Detects never-before-seen (Zero-Day) attacks, custom binaries, undocumented LOLBins,
and novel obfuscation chains WITHOUT relying on pre-written Sigma signatures by scoring
universal attacker physics:
  1. Anomalous Parent -> Child process lineage (Office/Browser/Web/DB -> Shell/Staging)
  2. Execution from untrusted staging paths or binary masquerading
  3. Shannon entropy & structural obfuscation density (carets, backticks, concat, mixed-case,
     invisible Unicode smuggling) with hash/UUID false-positive guards
  4. Multi-capability intent fusion (network egress + stealth/evasion + sensitive targets
     + pipe/chain execution)
  5. Optional Local UEBA rarity boost for first-time-seen host/process/lineage anomalies

Zero GPU, zero cloud, pure Python stdlib, sub-millisecond per event.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from muharraqi.soc.models import SigmaAlert, WindowsLogEvent
from muharraqi.soc.sigma_filter import deobfuscate_command

__all__ = [
    "BehavioralAnomalyEngine",
    "BehavioralAssessment",
    "UEBARarityProvider",
    "decode_obfuscated_ips",
    "detect_dns_tunneling_labels",
    "shannon_entropy",
]


class UEBARarityProvider(Protocol):
    """Minimal protocol for optional Local UEBA baseline rarity lookup."""

    def rarity_bonus(self, event: WindowsLogEvent) -> tuple[int, tuple[str, ...]]:
        """Return ``(bonus_points, reason_codes)`` if the event is rare on this host."""
        ...


@dataclass(frozen=True, slots=True)
class BehavioralAssessment:
    """Explainable behavioral risk breakdown for a single telemetry event."""

    score: int
    is_anomalous: bool
    severity: str
    signals: tuple[str, ...]
    capabilities: tuple[str, ...]
    entropy: float
    inferred_techniques: tuple[str, ...]
    summary_en: str
    summary_ar: str
    is_grey_zone: bool = False
    decoded_hints: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Process lineage & path taxonomies (behavioral categories, NOT tool names)
# ---------------------------------------------------------------------------
_HIGH_RISK_PARENTS: frozenset[str] = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "msaccess.exe",
        "mspub.exe",
        "acrord32.exe",
        "acrobat.exe",
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "w3wp.exe",
        "sqlservr.exe",
        "mysqld",
        "mysqld.exe",
        "postgres",
        "postgres.exe",
        "nginx",
        "apache2",
        "httpd",
        "php-fpm",
        "tomcat",
        "wsmprovhost.exe",
    }
)

_SYSTEM_SPAWN_PARENTS: frozenset[str] = frozenset(
    {
        "explorer.exe",
        "svchost.exe",
        "services.exe",
        "wmiprvse.exe",
        "taskeng.exe",
        "taskhostw.exe",
        "cron",
        "crond",
        "systemd",
        "sshd",
    }
)

_SCRIPT_OR_SHELL_CHILDREN: frozenset[str] = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "pwsh",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "sh",
        "bash",
        "dash",
        "zsh",
        "ksh",
        "python",
        "python3",
        "python.exe",
        "perl",
        "ruby",
        "php",
        "lua",
        "awk",
        "node",
        "node.exe",
    }
)

_BENIGN_UPDATER_CHILDREN: frozenset[str] = frozenset(
    {
        "msiexec.exe",
        "trustedinstaller.exe",
        "googleupdate.exe",
        "microsoftedgeupdate.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "mpcmdrun.exe",
        "git.exe",
        "dotnet.exe",
        "pytest.exe",
        "code.exe",
        "conhost.exe",
    }
)

_TRUSTED_SUBPATHS: tuple[str, ...] = (
    "\\programdata\\microsoft\\windows defender\\",
    "\\programdata\\microsoft\\windows defender advanced threat protection\\",
    "\\programdata\\microsoft\\windows\\",
)

_UNTRUSTED_STAGING_PATHS: tuple[str, ...] = (
    "\\users\\public\\",
    "\\programdata\\",
    "\\windows\\temp\\",
    "\\windows\\tasks\\",
    "\\windows\\tracing\\",
    "\\windows\\registration\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\perflogs\\",
    "\\$recycle.bin\\",
    "/dev/shm/",
    "/tmp/",
    "/var/tmp/",
    "/run/shm/",
    "/.cache/",
)

_SYSTEM_BINARIES_EXPECTED_DIRS: dict[str, tuple[str, ...]] = {
    "svchost.exe": ("\\windows\\system32\\", "\\windows\\syswow64\\"),
    "lsass.exe": ("\\windows\\system32\\",),
    "csrss.exe": ("\\windows\\system32\\",),
    "services.exe": ("\\windows\\system32\\",),
    "explorer.exe": ("\\windows\\",),
    "sshd": ("/usr/sbin/", "/sbin/"),
    "systemd": ("/lib/systemd/", "/usr/lib/systemd/", "/sbin/"),
}

# ---------------------------------------------------------------------------
# Obfuscation & Shannon Entropy Regexes
# ---------------------------------------------------------------------------
_DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|txt|jpg|png|zip)\.(?:exe|bat|cmd|ps1|vbs|js|scr|hta|com|sh)\b",
    re.IGNORECASE,
)
_HASH_CONTEXT_RE = re.compile(
    r"(?i)(?:sha(?:1|256|512)|md5|hash(?:file)?|digest|checksum|etag|commit|token_id)\s*[:=\s]+"
    r"[A-Fa-f0-9]{32,128}"
)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{36,}")
_INVISIBLE_SMUGGLE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000E0000-\U000E007F]"
    r"|[\uFE00-\uFE0F\U000E0100-\U000E01EF]{6,}"
)
_MIXED_CASE_WORD_RE = re.compile(r"\b[A-Za-z]{6,}\b")
_CONCAT_OPS_RE = re.compile(r"""['"]\s*\+\s*['"]""")
_PUBLIC_IPV4_RE = re.compile(
    r"\b(?!127\.|10\.|0\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"
    r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

# ---------------------------------------------------------------------------
# Universal Attacker Capability Detectors (Behavior-driven, tool-agnostic)
# ---------------------------------------------------------------------------
_CAP_NETWORK_RE = re.compile(
    r"(?i)(?:https?://|ftp://|sftp://|wss?://|tcp://|udp://|"
    r"\b(?:socket|connect|tcpclient|webclient|urllib|http\.client|requests\.get|"
    r"requests\.post|fetch\(|xmlhttp|send-mailmessage|reverse|tunnel|proxy|portforward|"
    r"bind-port|listenport|upload|exfil|webhook|pastebin|raw\.githubusercontent|discord\.com/api)\b)"
)
_CAP_STEALTH_EVASION_RE = re.compile(
    r"(?i)(?:--headless|--silent|\b-silent\b|/quiet\b|\b-w\s*(?:1|hidden)\b|"
    r"-windowstyle\s*(?:1|hidden)|nohup\s+|setsid\s+|disown\b|2>&1\s*&|"
    r"frombase64|base64\s+-d|base64\s+--decode|openssl\s+enc|\bxxd\b|\bgzip\b|"
    r"\bxor\b|\beval\s*\(|\bexec\s*\(|\bexecv|\bscriptblock\b|\bvirtualalloc\b|"
    r"\bctypes\b|\bmmap\b|\bptrace\b|\bamsi\b|\betw\b|\bunhook\b|\bsyscall\b|"
    r"\breflect(?:ion|ive)\b|\bin-memory\b|\bmemorystream\b|\bmarshal::copy\b)"
)
_CAP_SENSITIVE_TARGET_RE = re.compile(
    r"(?i)(?:\blsass\b|\bntds\b|\bsam\b|\bshadow\b|\bsudoers\b|/etc/pam\.d|"
    r"authorized_keys|serviceaccount/token|169\.254\.169\.254|metadata\.google|"
    r"/proc/(?:\d+|self)/(?:mem|maps|environ|fd)|memfd_create|\bbpf\b|\bnsenter\b|"
    r"docker\.sock|\bvssadmin\b|\bwbadmin\b|shadowcopy|defender|auditctl|wevtutil|"
    r"\.sys\b|\.ko\b|kerberos|domain\s+admins|enterprise\s+admins|login\s+data|"
    r"\\chrome\\user\s+data|\\.ssh\\id_|/\.ssh/id_|\.aws[/\\]credentials|\.kube[/\\]config|"
    r"\bvault\b|\bcredential|\bpassword|\bsecret|\bkeychain|\bwallet\.dat|"
    r"msds-delegated|certificatetemplate|portproxy|ld_preload|ld\.so\.preload)"
)
_CAP_PIPE_CHAIN_EXEC_RE = re.compile(
    r"(?i)(?:\|\s*(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|iex|python3?|perl)\b|"
    r"&&\s*(?:%temp%|/tmp/|/dev/shm/|\./|start\s+|chmod\s+\+x)|"
    r";\s*chmod\s+\+x\b|"
    r"\$\([^)]*(?:http|curl|wget|base64|cat\s+/var/run/secrets)[^)]*\))"
)
_BENIGN_DEV_EXCLUSIONS_RE = re.compile(
    r"(?i)(?:\bpytest\b|\bgit\s+(?:status|pull|push|commit|log|diff)\b|"
    r"\bpip\s+install\b|\bnpm\s+(?:install|test|run)\b|\bdocker\s+ps\b|"
    r"\bkubectl\s+get\s+pods\b|\bsystemctl\s+status\b|\bjournalctl\s+-n\b|"
    r"\bget-winevent\b|\bget-service\b|\bchannelsjson\b|\bwindows\s+defender\s+signature\b|"
    r"\bstatus\.cloudflare\.com\b|\bapi\.github\.com/repos\b)"
)
# Any dangerous override, shell chain, external IP, or sensitive path REVOKES dev exemption!
_DEV_OVERRIDE_TAINT_RE = re.compile(
    r"(?i)(?:core\.(?:sshcommand|fsmonitor|pager|editor|hooksPath)|credential\.helper|"
    r"--upload-pack|--receive-pack|\|\s*[a-z]|&&|;|\$\(|`|\bcurl\b|\bwget\b|"
    r"\bpowershell\b|\bcmd(?:\.exe)?\b|https?://(?!api\.github\.com|status\.cloudflare\.com)|"
    r"\.ssh[/\\]|\.aws[/\\]|/etc/shadow|\blsass\b)"
)
_DEVTOOL_CONFIG_EXEC_RE = re.compile(
    r"(?i)(?:core\.(?:sshcommand|fsmonitor|pager|hookspath)|credential\.helper|"
    r"--upload-pack\s*=|--receive-pack\s*=|--checkpoint-action\s*=\s*exec|"
    r"\b(?:proxycommand|localcommand)\s*=)"
)
_DECIMAL_OR_HEX_IP_RE = re.compile(
    r"(?i)(?:(?:-h|--host|-c|--connect|-s|--server|ip=|addr=|https?://|tcp://)\s*)"
    r"(0x[0-9a-f]{8}|[1-4]\d{8,9})\b"
)
_DNS_QUERY_TOOL_RE = re.compile(
    r"(?i)(?:\b(?:nslookup|resolve-dnsname|dig|host)\b|dnsquery|queryname=)"
)
_DNS_ENCODED_SUBDOMAIN_RE = re.compile(
    r"\b([0-9a-fA-F]{20,}|[A-Z2-7]{24,})(?:\.[A-Za-z0-9_-]{8,})+\.[a-zA-Z]{2,10}\b"
)
_RAW_SOCKET_COPROCESS_RE = re.compile(
    r"(?i)(?:/inet/(?:tcp|udp)/|/dev/(?:tcp|udp)/|\|&\s*getline|getline\b.*\|&|"
    r"0<&\d+|>&\d+\s*2>&1|\bdup2\s*\()"
)
_PS_WILDCARD_CMD_RE = re.compile(
    r"(?i)(?:&|\.)\s*\(\s*(?:get-command|gcm|get-alias|gal)\s+[^)]*\*[^)]*\)"
)
_PS_BYTE_ARRAY_RE = re.compile(
    r"(?i)\[byte\[\]\]\s*\(\s*(?:0x[0-9a-f]{1,2}|\d{1,3})(?:\s*,\s*(?:0x[0-9a-f]{1,2}|\d{1,3})){4,}\s*\)"
)
_SIDELOAD_SYSTEM_DLLS: frozenset[str] = frozenset(
    {
        "version.dll",
        "dbghelp.dll",
        "winmm.dll",
        "cryptbase.dll",
        "uxtheme.dll",
        "wtsapi32.dll",
        "msimg32.dll",
        "dwmapi.dll",
        "profapi.dll",
        "netapi32.dll",
        "secur32.dll",
        "userenv.dll",
        "dpapi.dll",
        "propsys.dll",
    }
)
_UNSIGNED_LOAD_RE = re.compile(
    r"(?i)(?:signed\s*[:=]\s*false|signaturestatus\s*[:=]\s*(?:unavailable|invalid|untrusted))"
)
_PROXY_EXEC_EXT_RE = re.compile(
    r"(?i)(?:\\users\\public\\|\\temp\\|\\windows\\temp\\|\\appdata\\|\\programdata\\|"
    r"\\downloads\\)[^\s\"']+\.(?:dll|ocx|cpl|sct|xsl|inf|hta)\b"
)
# Structural curiosity markers for Stage 2.7 Grey-Zone Autonomous AI Hunting
_GREY_ZONE_CURIOSITY_RE = re.compile(
    r"(?i)(?:\b(?:gawk|awk|lua|perl|ruby|sqlite3|tar|find|zip|python3?|node|pwsh|"
    r"powershell|cmd|bash|sh|mshta|wscript|cscript|rundll32|regsvr32|nslookup|dig|"
    r"ssh|scp|rsync|rclone|git|curl|wget|certutil|bitsadmin|msbuild|csc|vbc|"
    r"installutil|regasm|regsvcs|aws|gcloud|az|kubectl|docker|podman|crictl|helm|"
    r"fltmc|bcdedit|udevadm|setx)\b.*"
    r"(?:-e\b|-c\b|\.shell\b|--checkpoint|--config|--eval|/noconsolelogger|\.xml\b|"
    r"iam\b|s3\b|public-read|create-access-key|unload\b|reload-rules|root/subscription|"
    r"__eventfilter|commandlineeventconsumer|--overrides|hostpid|hostnetwork|hostpath|"
    r"privileged|sys_admin|--pid=host|cor_enable_profiling|cor_profiler|coreclr_profiler|"
    r"dotnet_startup_hooks|ld_preload|dyld_insert_libraries|node_options|pythonstartup|"
    r"http|tcp|udp|@|exec|eval|reverse|"
    r"socket|connect|export|dump|secret|token|key|passwd|shadow|vault|env|base64|base32|0x)|"
    r"/etc/udev/rules\.d/|/etc/init\.d/|/etc/rc\.local|/etc/profile\.d/|"
    r"(?:>>?\s*/etc/|tee\s+(?:-a\s+)?/etc/|sed\s+-i[^\n]*/etc/)|"
    r"msds-keycredentiallink|\\winlogon\\|image\s+file\s+execution\s+options|"
    r"\b(?:cor_enable_profiling|cor_profiler|coreclr_profiler|dotnet_startup_hooks|"
    r"ld_preload|dyld_insert_libraries)\b|"
    r"\bhh(?:\.exe)?\s+https?://|"
    r"\b(?:fltmc(?:\.exe)?\s+unload|bcdedit(?:\.exe)?\s+/set|setenforce\s+0)\b|"
    r"(?:dd\s+if=|tail\s+-c).*\|\s*(?:zcat|gunzip|gzip\s+-d|python3?|sh|bash|perl|ruby)\b)"
)
_CONTAINER_BREAKOUT_RE = re.compile(
    r"(?i)(?:\b(?:kubectl|docker|podman|crictl|nerdctl)\b.*"
    r"(?:hostpid|hostnetwork|hostpath|\"privileged\"\s*:\s*true|--privileged|"
    r"--pid=host|--net=host|sys_admin))"
)
_ENV_HIJACK_RE = re.compile(
    r"(?i)\b(?:cor_enable_profiling|cor_profiler|cor_profiler_path|coreclr_profiler|"
    r"dotnet_startup_hooks|ld_preload|dyld_insert_libraries)\b"
)
_SYS_CONFIG_PERSIST_WRITE_RE = re.compile(
    r"(?i)(?:>>?\s*/etc/(?:ssh/sshd_config|pam\.d/|profile\.d/|udev/rules\.d/|"
    r"ld\.so\.preload|sudoers|cron|systemd/system/|init\.d/|rc\.local)|"
    r"\b(?:tee\s+(?:-a\s+)?|sed\s+-i[^\n]*)/etc/(?:ssh/sshd_config|pam\.d/|profile\.d/|"
    r"udev/rules\.d/|ld\.so\.preload|sudoers|cron|systemd/system/|init\.d/|rc\.local))"
)
_HIGH_RISK_GREY_EVENT_IDS: frozenset[int] = frozenset(
    {6, 7, 8, 10, 19, 20, 21, 22, 104, 1102, 4662, 4697, 4698, 5136, 5137, 7045}
)


_NON_PUBLIC_V4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)


def decode_obfuscated_ips(text: str) -> list[str]:
    """Decode 32-bit decimal or 0x-hex encoded public IPv4 addresses into dotted form."""
    decoded: list[str] = []
    for m in _DECIMAL_OR_HEX_IP_RE.finditer(text):
        raw = m.group(1)
        try:
            val = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
            if not (16_777_216 <= val <= 3_758_096_383):
                continue
            ip_obj = ipaddress.IPv4Address(val)
            if any(ip_obj in net for net in _NON_PUBLIC_V4_NETS):
                continue
            ip_str = str(ip_obj)
            if ip_str not in decoded:
                decoded.append(ip_str)
        except ValueError:
            continue
    return decoded


def detect_dns_tunneling_labels(text: str, *, event_id: int = 0) -> list[str]:
    """Detect long hex/base32 encoded DNS labels indicative of DNS tunneling exfiltration."""
    if event_id != 22 and not _DNS_QUERY_TOOL_RE.search(text):
        return []
    hits: list[str] = []
    for m in _DNS_ENCODED_SUBDOMAIN_RE.finditer(text):
        fqdn = m.group(0)
        label = m.group(1)
        if len(label) >= 20 and shannon_entropy(label) >= 3.2:
            hits.append(fqdn[:80])
    return hits


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower().strip("\"' ")


def _count_case_flips(word: str) -> int:
    flips = 0
    for i in range(1, len(word)):
        if word[i].isupper() != word[i - 1].isupper():
            flips += 1
    return flips


def _has_random_case_jitter(text: str) -> bool:
    """Detect obfuscated alternating casing like ``pOwErShElL`` or ``dOwNlOaD``."""
    jitter_words = 0
    for m in _MIXED_CASE_WORD_RE.finditer(text):
        w = m.group(0)
        if w.islower() or w.isupper() or w.istitle():
            continue
        # Normal CamelCase/PascalCase names (e.g. MsMpEng, InvokeWebRequest) have <= 4 flips.
        # Alternating obfuscation (pOwErShElL, cUrLoAdEr, dOwNlOaD) has >= 5 transitions.
        flips = _count_case_flips(w)
        if flips >= 5 and (flips / len(w)) >= 0.45:
            jitter_words += 1
    return jitter_words >= 1


def _max_payload_entropy(cmd: str) -> tuple[float, int]:
    """Return ``(max_entropy, token_length)`` over non-hash/non-UUID long tokens."""
    stripped = _HASH_CONTEXT_RE.sub(" ", cmd)
    stripped = _UUID_RE.sub(" ", stripped)
    # Remove standard benign URL path segments before checking raw blob entropy
    best_h = 0.0
    best_len = 0
    for m in _LONG_TOKEN_RE.finditer(stripped):
        tok = m.group(0)
        # Skip pure hex tokens of exact SHA256/SHA1/MD5 length (handled separately if suspicious)
        if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", tok):
            continue
        # Skip standard filesystem paths or benign build artifact tokens
        if tok.lower().startswith(("http", "c_", "windows", "program")):
            continue
        h = shannon_entropy(tok)
        if h > best_h:
            best_h = h
            best_len = len(tok)
    return best_h, best_len


def _infer_techniques(
    signals: set[str], capabilities: set[str], platform: str
) -> tuple[str, ...]:
    """Infer grounded MITRE ATT&CK technique IDs from pure behavioral signals."""
    techs: list[str] = []
    if any(s.startswith("system_binary_untrusted_dll_proxy") for s in signals):
        techs.append("T1218")
    if any(s.startswith("covert_dns_tunneling") for s in signals):
        techs.append("T1048.003")
    if any(s.startswith(("unsigned_dll_sideloading", "hijacked_system_dll")) for s in signals):
        techs.append("T1574.002")
    if any(s.startswith("raw_socket_coprocess") for s in signals):
        techs.append("T1059.004" if platform == "linux" else "T1059.001")
    if "invisible_unicode_smuggling" in signals or any(
        s.startswith(("obfuscation_", "high_shannon_", "random_case_", "ps_wildcard_"))
        for s in signals
    ):
        techs.append("T1027")
    if "sensitive_target" in capabilities and "network_egress" in capabilities:
        techs.append("T1041")
    if "anomalous_parent_child_shell" in signals:
        techs.append("T1059.004" if platform == "linux" else "T1059.001")
    if "binary_masquerading" in signals:
        techs.append("T1036")
    if "stealth_or_evasion" in capabilities:
        techs.append("T1562.001")
    if "network_egress" in capabilities and "pipe_or_chain_exec" in capabilities:
        techs.append("T1105")
    if not techs:
        techs.append("T1059.004" if platform == "linux" else "T1059.001")
    return tuple(dict.fromkeys(techs))


class BehavioralAnomalyEngine:
    """Stage 2.5 Zero-Signature Behavioral Anomaly Scorer."""

    def __init__(
        self,
        *,
        threshold: int = 60,
        ueba_baseline: UEBARarityProvider | None = None,
    ) -> None:
        self.threshold = threshold
        self.ueba_baseline = ueba_baseline

    def assess_event(self, event: WindowsLogEvent) -> BehavioralAssessment:
        """Score an event purely on behavioral physics without Sigma signatures."""
        cmd = event.command_line or ""
        details = event.details or ""
        deobf_cmd = deobfuscate_command(cmd)
        decoded_hints: list[str] = []
        if deobf_cmd != cmd:
            added = deobf_cmd[len(cmd) :].strip()
            if added:
                decoded_hints.append(f"deobfuscated:{added[:160]}")

        blob = f"{deobf_cmd} {details}".strip()
        blob_lower = blob.lower()
        img_lower = (event.image or "").lower()
        parent_base = _basename(event.parent_image)
        child_base = _basename(event.image)

        # Quick benign admin/developer sanity guard: NEVER allowlist if the command contains
        # config overrides, shell chaining, external IPs, sensitive paths, or invisible chars!
        is_explicit_benign_dev = bool(_BENIGN_DEV_EXCLUSIONS_RE.search(blob)) and not (
            _INVISIBLE_SMUGGLE_RE.search(blob)
            or _DEV_OVERRIDE_TAINT_RE.search(blob)
            or _PUBLIC_IPV4_RE.search(blob)
            or parent_base in _HIGH_RISK_PARENTS
        )

        score = 0
        signals: list[str] = []
        capabilities: list[str] = []

        # ------------------------------------------------------------------
        # 1. Parent -> Child Process Lineage Physics
        # ------------------------------------------------------------------
        is_trusted_subpath = any(tp in img_lower for tp in _TRUSTED_SUBPATHS)
        in_untrusted_path = (
            any(p in img_lower for p in _UNTRUSTED_STAGING_PATHS) and not is_trusted_subpath
        )
        if not in_untrusted_path and not is_trusted_subpath and cmd:
            cmd_norm = cmd.lower().replace("/", "\\")
            if (
                any(p in cmd_norm for p in _UNTRUSTED_STAGING_PATHS)
                and not any(tp in cmd_norm for tp in _TRUSTED_SUBPATHS)
                and re.search(
                    r"(?i)(?:\.(?:exe|dll|ps1|bat|vbs|sh|elf|bin|so|py|sys)\b|/tmp/\S+|/dev/shm/\S+)",
                    cmd,
                )
            ):
                in_untrusted_path = True

        if parent_base in _HIGH_RISK_PARENTS and child_base not in _BENIGN_UPDATER_CHILDREN:
            if child_base in _SCRIPT_OR_SHELL_CHILDREN:
                score += 45
                signals.append(f"anomalous_parent_child_shell:{parent_base}->{child_base}")
            elif in_untrusted_path:
                score += 45
                signals.append(f"anomalous_parent_untrusted_child:{parent_base}->{child_base}")
            elif child_base and child_base != parent_base:
                score += 20
                signals.append(f"unusual_parent_child:{parent_base}->{child_base}")
        elif (
            parent_base in _SYSTEM_SPAWN_PARENTS
            and in_untrusted_path
            and child_base not in _BENIGN_UPDATER_CHILDREN
        ):
            score += 35
            signals.append(f"suspicious_system_parent_staging:{parent_base}->{child_base}")

        # ------------------------------------------------------------------
        # 2. Untrusted Staging Path & Masquerading Physics
        # ------------------------------------------------------------------
        if in_untrusted_path and not is_explicit_benign_dev:
            score += 25
            signals.append("untrusted_staging_path")

        if _DOUBLE_EXT_RE.search(f"{event.image} {cmd}"):
            score += 35
            signals.append("binary_masquerading:double_extension")

        if child_base in _SYSTEM_BINARIES_EXPECTED_DIRS and img_lower:
            norm_img = img_lower.replace("/", "\\") if "\\" in img_lower else img_lower
            expected = _SYSTEM_BINARIES_EXPECTED_DIRS[child_base]
            if not any(exp in norm_img for exp in expected):
                score += 45
                signals.append(f"binary_masquerading:wrong_path:{child_base}")

        # ------------------------------------------------------------------
        # 3. Shannon Entropy & Structural Obfuscation Density
        # ------------------------------------------------------------------
        max_h, max_tok_len = _max_payload_entropy(cmd)
        if max_h >= 4.75 and max_tok_len >= 48 and not is_explicit_benign_dev:
            score += 30
            signals.append(f"high_shannon_entropy_payload:H={max_h:.2f}")

        if cmd.count("^") >= 4 or cmd.count("`") >= 4:
            score += 35
            signals.append("obfuscation_escape_density")

        if len(_CONCAT_OPS_RE.findall(cmd)) >= 3:
            score += 30
            signals.append("obfuscation_concat_nesting")

        if _has_random_case_jitter(cmd) and not is_explicit_benign_dev:
            score += 30
            signals.append("random_case_obfuscation")

        if _INVISIBLE_SMUGGLE_RE.search(f"{event.user} {event.hostname} {blob}"):
            score += 40
            signals.append("invisible_unicode_smuggling")

        if len(cmd) >= 60 and not is_explicit_benign_dev:
            stripped_json = cmd.strip()
            if not (stripped_json.startswith("{") and stripped_json.endswith("}")):
                non_alnum = sum(1 for c in cmd if not c.isalnum() and not c.isspace())
                density = non_alnum / len(cmd)
                if density >= 0.36:
                    score += 25
                    signals.append(f"abnormal_symbol_density:{density:.2f}")

        # ------------------------------------------------------------------
        # 4. Universal Capability Fusion & 0-Day Physics (Tool-Agnostic)
        # ------------------------------------------------------------------
        # 4a. Universal Encoded-IP Normalization (Decimal 32-bit / 0x Hex Public IPs)
        obf_ips = decode_obfuscated_ips(blob)
        if obf_ips:
            score += 45
            signals.append(f"obfuscated_ip_encoding:{obf_ips[0]}")
            decoded_hints.append(f"decoded_public_ip:{','.join(obf_ips)}")

        # 4b. Covert DNS Tunneling Physics (long hex/base32 subdomain labels)
        dns_hits = detect_dns_tunneling_labels(blob, event_id=event.event_id)
        if dns_hits:
            score += 65
            signals.append(f"covert_dns_tunneling_exfil:{dns_hits[0][:36]}")
            decoded_hints.append(f"dns_tunnel_fqdn:{dns_hits[0]}")

        # 4c. Sysmon EventID 7 Unsigned DLL Side-Loading & System DLL Hijacking
        loaded_dll = (
            event.target_filename
            or str(event.raw.get("ImageLoaded", ""))
            or ""
        ).lower()
        if event.event_id == 7 or loaded_dll.endswith(".dll"):
            dll_base = _basename(loaded_dll)
            dll_untrusted = any(p in loaded_dll for p in _UNTRUSTED_STAGING_PATHS) or (
                "\\downloads\\" in loaded_dll
            )
            is_unsigned = bool(_UNSIGNED_LOAD_RE.search(details)) or (
                str(event.raw.get("Signed", "")).lower() == "false"
            )
            if dll_untrusted and is_unsigned:
                score += 45
                signals.append(f"unsigned_dll_sideloading:{dll_base or 'unknown.dll'}")
            if (
                dll_base in _SIDELOAD_SYSTEM_DLLS
                and loaded_dll
                and "\\windows\\system32\\" not in loaded_dll
                and "\\windows\\syswow64\\" not in loaded_dll
            ):
                score += 25
                signals.append(f"hijacked_system_dll_name:{dll_base}")

        # 4c-ii. Universal System32 Proxy-DLL Execution (wuauclt, control, mavinject, etc.)
        if (
            ("\\windows\\system32\\" in img_lower or "\\windows\\syswow64\\" in img_lower)
            and _PROXY_EXEC_EXT_RE.search(cmd)
            and not any(tp in cmd.lower() for tp in _TRUSTED_SUBPATHS)
        ):
            score += 45
            signals.append(f"system_binary_untrusted_dll_proxy:{child_base}")

        # 4d. Dev-Tool Config-Exec Hooks (git core.sshCommand/fsmonitor, tar checkpoint-action)
        if _DEVTOOL_CONFIG_EXEC_RE.search(blob):
            score += 45
            signals.append("devtool_config_exec_abuse")

        # 4e. Raw Coprocess / Socket Stream Primitives (gawk /inet/tcp/, |&, 0<&, dup2)
        if _RAW_SOCKET_COPROCESS_RE.search(blob):
            score += 60
            signals.append("raw_socket_coprocess_shell")

        # 4f. PowerShell Dynamic Wildcard Command Resolution & [byte[]](0x...) Hex Arrays
        if _PS_WILDCARD_CMD_RE.search(cmd):
            score += 45
            signals.append("ps_wildcard_command_resolution")
        if _PS_BYTE_ARRAY_RE.search(cmd):
            score += 35
            signals.append("obfuscation_byte_array_encoding")

        # 4g. Direct Shell Write to Sensitive Linux Auth/Startup Config (/etc/ssh/sshd_config, etc.)
        if _SYS_CONFIG_PERSIST_WRITE_RE.search(blob):
            score += 20
            signals.append("system_config_persistence_write")

        # 4h. Container / K8s Host-Breakout Privileges & Runtime Env-Var DLL/Hook Hijacking
        if _CONTAINER_BREAKOUT_RE.search(blob):
            score += 25
            signals.append("container_host_breakout_flags")
        if _ENV_HIJACK_RE.search(blob):
            score += 25
            signals.append("env_var_execution_hijack")

        if not is_explicit_benign_dev:
            if (
                _CAP_NETWORK_RE.search(blob)
                or _PUBLIC_IPV4_RE.search(blob)
                or bool(obf_ips)
                or bool(dns_hits)
                or bool(_RAW_SOCKET_COPROCESS_RE.search(blob))
            ):
                capabilities.append("network_egress")
            if (
                _CAP_STEALTH_EVASION_RE.search(blob)
                or bool(_PS_WILDCARD_CMD_RE.search(cmd))
                or bool(_PS_BYTE_ARRAY_RE.search(cmd))
            ):
                capabilities.append("stealth_or_evasion")
            if _CAP_SENSITIVE_TARGET_RE.search(blob_lower):
                capabilities.append("sensitive_target")
            if _CAP_PIPE_CHAIN_EXEC_RE.search(blob) or bool(_RAW_SOCKET_COPROCESS_RE.search(blob)):
                capabilities.append("pipe_or_chain_exec")

            cap_set = set(capabilities)
            if len(cap_set) >= 3:
                score += 50
                signals.append(f"triple_capability_kill_intent:{'+'.join(sorted(cap_set))}")
            elif len(cap_set) == 2:
                score += 30
                signals.append(f"dual_capability_fusion:{'+'.join(sorted(cap_set))}")

            if "network_egress" in cap_set and "sensitive_target" in cap_set:
                score += 20
                signals.append("potential_exfiltration_or_remote_theft")
            if "stealth_or_evasion" in cap_set and in_untrusted_path:
                score += 20
                signals.append("stealth_staging_execution")
            if "stealth_or_evasion" in cap_set and "sensitive_target" in cap_set:
                score += 20
                signals.append("evasive_sensitive_access")
            if "network_egress" in cap_set and "pipe_or_chain_exec" in cap_set:
                score += 20
                signals.append("remote_pipe_execution")
            if "network_egress" in cap_set and in_untrusted_path:
                score += 20
                signals.append("network_from_untrusted_staging")

        # ------------------------------------------------------------------
        # 5. Local UEBA Rarity Boost (only amplifies existing behavioral smoke)
        # ------------------------------------------------------------------
        if self.ueba_baseline is not None and score >= 30:
            bonus, ueba_reasons = self.ueba_baseline.rarity_bonus(event)
            if bonus > 0:
                score += bonus
                signals.extend(ueba_reasons)

        final_score = min(100, score)
        is_anomalous = final_score >= self.threshold
        # Stage 2.7 Grey-Zone Curiosity Gate: subtle/novel events that did not cross 60
        # get handed to the Autonomous AI Zero-Day Hunter so the local LLM decides itself!
        is_grey_zone = (
            not is_anomalous
            and not is_explicit_benign_dev
            and (
                final_score >= 15
                or len(capabilities) >= 1
                or bool(decoded_hints)
                or bool(_GREY_ZONE_CURIOSITY_RE.search(blob))
                or event.event_id in _HIGH_RISK_GREY_EVENT_IDS
            )
        )
        if final_score >= 90:
            severity = "critical"
        elif final_score >= 75:
            severity = "high"
        elif final_score >= self.threshold:
            severity = "medium"
        else:
            severity = "low"

        inferred = _infer_techniques(set(signals), set(capabilities), event.platform.lower())
        sig_preview = ", ".join(signals[:4]) if signals else "none"
        summary_en = (
            f"Zero-signature behavioral anomaly (score={final_score}/100, "
            f"entropy={max_h:.2f}): {sig_preview}"
        )
        summary_ar = (
            f"شذوذ سلوكي بدون توقيع (الدرجة {final_score}/100، إنتروبيا {max_h:.2f}): "
            f"{sig_preview}"
        )
        return BehavioralAssessment(
            score=final_score,
            is_anomalous=is_anomalous,
            severity=severity,
            signals=tuple(signals),
            capabilities=tuple(capabilities),
            entropy=round(max_h, 3),
            inferred_techniques=inferred,
            summary_en=summary_en,
            summary_ar=summary_ar,
            is_grey_zone=is_grey_zone,
            decoded_hints=tuple(decoded_hints),
        )

    def scan_unmatched_events(
        self,
        events: Iterable[WindowsLogEvent],
        *,
        already_matched_keys: set[tuple[str, int, str, str]] | None = None,
    ) -> list[SigmaAlert]:
        """Promote unseen events with score >= threshold into Zero-Day behavioral alerts."""
        matched = already_matched_keys or set()
        alerts: list[SigmaAlert] = []
        idx = 1
        for event in events:
            ev_key = (event.timestamp, event.event_id, event.image, event.command_line)
            if ev_key in matched:
                continue
            assessment = self.assess_event(event)
            if not assessment.is_anomalous:
                continue
            alerts.append(
                SigmaAlert(
                    alert_id=f"BEHAV-{idx:04d}",
                    rule_id="behavioral-zeroday-anomaly",
                    rule_title=(
                        f"Zero-Signature Behavioral Anomaly (Score {assessment.score}/100)"
                    ),
                    rule_title_ar=(
                        f"شذوذ سلوكي بدون توقيع — احتمال هجوم جديد/Zero-Day "
                        f"(الدرجة {assessment.score}/100)"
                    ),
                    rule_description=assessment.summary_en,
                    severity=assessment.severity,
                    event=event,
                    mitre_techniques=assessment.inferred_techniques,
                    matched_tags=assessment.signals,
                    backend="behavioral_stage2_5",
                )
            )
            idx += 1
        return alerts
