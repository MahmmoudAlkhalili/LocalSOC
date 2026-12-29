"""LocalSOC v4.0 Pillar 3: Safe Human-in-the-Loop SOAR Containment Playbook Engine.

Generates OS- and MITRE-tailored containment playbooks (Windows, Linux, Kubernetes/Cloud)
with Dry-Run inspection, exact Containment commands, and Rollback commands.
Security-by-design guarantees:
  1. NEVER auto-executes destructive commands (strict Human-in-the-Loop approval model).
  2. Sanitizes every interpolated IOC (IP, username, process, registry path) through strict
     allowlist character filters so attacker-controlled telemetry can NEVER inject shell
     metacharacters into an analyst's SOAR command.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from muharraqi.soc.attack_graph import extract_iocs
from muharraqi.soc.models import SigmaAlert

__all__ = [
    "ContainmentPlaybook",
    "PlaybookStep",
    "generate_soar_playbook",
]

_SAFE_IDENT_RE = re.compile(r"[^A-Za-z0-9_.\\/@:-]")
_SAFE_REG_RE = re.compile(r"[^A-Za-z0-9_.\\{} -]")


def _safe_ident(raw: str, fallback: str) -> str:
    cleaned = _SAFE_IDENT_RE.sub("", (raw or "").strip())
    return cleaned[:96] if cleaned else fallback


def _safe_ip(raw: str) -> str | None:
    try:
        return str(ipaddress.IPv4Address(raw.strip()))
    except ValueError:
        return None


def _safe_reg_key(raw: str) -> str | None:
    cleaned = _SAFE_REG_RE.sub("", (raw or "").strip())
    if cleaned.upper().startswith(("HKLM\\", "HKCU\\", "HKCR\\", "HKU\\", "HKEY_")):
        return cleaned[:160]
    return None


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rsplit("/", 1)[-1].strip("\"' ")


@dataclass(frozen=True, slots=True)
class PlaybookStep:
    """One verified human-in-the-loop containment step with dry-run & rollback."""

    title_en: str
    title_ar: str
    risk_level: str  # low | medium | high
    dry_run_command: str
    containment_command: str
    rollback_command: str


@dataclass(frozen=True, slots=True)
class ContainmentPlaybook:
    """Bilingual safe SOAR playbook tailored to a single LocalSOC alert."""

    alert_id: str
    platform: str
    priority: str
    title_en: str
    title_ar: str
    mitre_techniques: tuple[str, ...]
    steps: tuple[PlaybookStep, ...]

    def to_markdown(self, *, language: str = "en") -> str:
        is_ar = language.lower().startswith("ar")
        hdr = self.title_ar if is_ar else self.title_en
        lines = [
            f"### {hdr}",
            f"- **Alert:** `{self.alert_id}` | **Platform:** `{self.platform}` | "
            f"**Priority:** `{self.priority.upper()}`",
            f"- **MITRE:** `{', '.join(self.mitre_techniques) or 'N/A'}`",
            "",
        ]
        for idx, step in enumerate(self.steps, start=1):
            st_title = step.title_ar if is_ar else step.title_en
            lines.extend(
                [
                    f"**{idx}. {st_title}** *(Risk: {step.risk_level})*",
                    f"- Dry-Run: `{step.dry_run_command}`",
                    f"- Containment: `{step.containment_command}`",
                    f"- Rollback: `{step.rollback_command}`",
                    "",
                ]
            )
        return "\n".join(lines)


def generate_soar_playbook(alert: SigmaAlert) -> ContainmentPlaybook:
    """Synthesize a safe, IOC-sanitized, OS-specific containment playbook for an alert."""
    ev = alert.event
    plat = (ev.platform or "windows").lower()
    blob_low = f"{ev.image} {ev.command_line} {ev.details} {ev.target_object}".lower()
    iocs = extract_iocs([alert])
    proc = _safe_ident(_basename(ev.image), "suspicious_proc")
    user_raw = ev.user.split("\\")[-1] if "\\" in ev.user else ev.user
    user_safe = _safe_ident(user_raw, "compromised_user")
    host_safe = _safe_ident(ev.hostname, "affected-host")
    ext_ip = _safe_ip(iocs.external_ips[0]) if iocs.external_ips else None
    reg_key = _safe_reg_key(iocs.registry_keys[0]) if iocs.registry_keys else None

    steps: list[PlaybookStep] = []

    # 1. Kubernetes / Cloud specific playbooks
    if "kubectl" in blob_low or "hostpid" in blob_low or "hostpath" in blob_low:
        plat = "kubernetes"
        steps.append(
            PlaybookStep(
                title_en="Inspect Privileged / HostPath Pods Across Namespaces",
                title_ar="فحص الحاويات ذات الصلاحيات العالية (Privileged / hostPID) في الكلاستر",
                risk_level="low",
                dry_run_command=(
                    "kubectl get pods -A -o custom-columns="
                    "NS:.metadata.namespace,NAME:.metadata.name,"
                    "HOSTPID:.spec.hostPID,PRIV:.spec.containers[*].securityContext.privileged"
                ),
                containment_command=(
                    "kubectl delete pod maint-diag --grace-period=0 --force -n default"
                ),
                rollback_command="kubectl apply -f approved_manifest.yaml",
            )
        )
        steps.append(
            PlaybookStep(
                title_en="Enforce Restricted Pod Security Admission on Namespace",
                title_ar="فرض سياسة Pod Security Restricted لمنع الهروب إلى المضيف",
                risk_level="medium",
                dry_run_command="kubectl label --dry-run=server ns default "
                "pod-security.kubernetes.io/enforce=restricted",
                containment_command="kubectl label --overwrite ns default "
                "pod-security.kubernetes.io/enforce=restricted",
                rollback_command="kubectl label ns default "
                "pod-security.kubernetes.io/enforce-",
            )
        )
    elif "aws " in blob_low and ("iam" in blob_low or "s3" in blob_low):
        plat = "cloud"
        steps.append(
            PlaybookStep(
                title_en="Audit & Deactivate Unauthorized AWS IAM Access Keys",
                title_ar="مراجعة وتعطيل مفاتيح AWS IAM غير المصرح بها",
                risk_level="medium",
                dry_run_command=f"aws iam list-access-keys --user-name {user_safe}",
                containment_command=(
                    f"aws iam update-access-key --user-name {user_safe} "
                    "--access-key-id <SUSPECT_KEY_ID> --status Inactive"
                ),
                rollback_command=(
                    f"aws iam update-access-key --user-name {user_safe} "
                    "--access-key-id <SUSPECT_KEY_ID> --status Active"
                ),
            )
        )
        steps.append(
            PlaybookStep(
                title_en="Block Public S3 Bucket Access",
                title_ar="إغلاق الوصول العام لحاويات Amazon S3 فوراً",
                risk_level="medium",
                dry_run_command="aws s3api get-public-access-block --bucket <TARGET_BUCKET>",
                containment_command=(
                    "aws s3api put-public-access-block --bucket <TARGET_BUCKET> "
                    "--public-access-block-configuration BlockPublicAcls=true,"
                    "IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
                ),
                rollback_command="aws s3api delete-public-access-block --bucket <TARGET_BUCKET>",
            )
        )
    elif plat == "linux":
        # Linux containment steps
        if ext_ip:
            steps.append(
                PlaybookStep(
                    title_en=f"Block External C2/Exfiltration IP ({ext_ip})",
                    title_ar=f"حظر عنوان IP الخارجي المشبوه ({ext_ip}) عبر جدار الحماية",
                    risk_level="medium",
                    dry_run_command=f"ss -antp | grep {ext_ip}",
                    containment_command=f"sudo iptables -I OUTPUT 1 -d {ext_ip} -j DROP",
                    rollback_command=f"sudo iptables -D OUTPUT -d {ext_ip} -j DROP",
                )
            )
        if "bpftool" in blob_low or "xdp" in blob_low:
            steps.append(
                PlaybookStep(
                    title_en="Audit & Detach Unauthorized eBPF/XDP Kernel Programs",
                    title_ar="فحص وفصل برامج eBPF / XDP غير المصرح بها من النواة",
                    risk_level="high",
                    dry_run_command="sudo bpftool prog show && sudo bpftool net show",
                    containment_command="sudo bpftool net detach xdp dev eth0",
                    rollback_command="sudo systemctl restart systemd-networkd",
                )
            )
        if "sshd_config" in blob_low or "authorizedkeyscommand" in blob_low:
            steps.append(
                PlaybookStep(
                    title_en="Verify sshd_config Integrity & Remove Backdoor Directives",
                    title_ar="تدقيق ملف sshd_config وإزالة أوامر AuthorizedKeysCommand الخلفية",
                    risk_level="medium",
                    dry_run_command=(
                        "sudo grep -nE 'AuthorizedKeysCommand|PermitRootLogin' "
                        "/etc/ssh/sshd_config"
                    ),
                    containment_command=(
                        "sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak && "
                        "sudo sed -i '/AuthorizedKeysCommand/d' /etc/ssh/sshd_config && "
                        "sudo sshd -t && sudo systemctl reload sshd"
                    ),
                    rollback_command=(
                        "sudo mv /etc/ssh/sshd_config.bak /etc/ssh/sshd_config && "
                        "sudo systemctl reload sshd"
                    ),
                )
            )
        steps.append(
            PlaybookStep(
                title_en=f"Preserve Process Telemetry & Lock Compromised Account ({user_safe})",
                title_ar=f"حفظ أدلة العملية وتعليق الحساب المشبوه ({user_safe}) مؤقتاً",
                risk_level="medium",
                dry_run_command=f"ps -ef | grep -i {proc} && id {user_safe}",
                containment_command=f"sudo passwd -l {user_safe} && sudo pkill -STOP -f {proc}",
                rollback_command=f"sudo passwd -u {user_safe}",
            )
        )
    else:
        # Windows containment steps
        if ext_ip:
            steps.append(
                PlaybookStep(
                    title_en=f"Block Outbound Traffic to External IP ({ext_ip})",
                    title_ar=f"حظر الاتصال الصادر إلى العنوان الخارجي ({ext_ip}) في جدار Windows",
                    risk_level="medium",
                    dry_run_command=(
                        f"Get-NetTCPConnection -RemoteAddress '{ext_ip}' "
                        "-ErrorAction SilentlyContinue"
                    ),
                    containment_command=(
                        f"New-NetFirewallRule -DisplayName 'LocalSOC-Block-{ext_ip}' "
                        f"-Direction Outbound -RemoteAddress '{ext_ip}' -Action Block"
                    ),
                    rollback_command=(
                        f"Remove-NetFirewallRule -DisplayName 'LocalSOC-Block-{ext_ip}'"
                    ),
                )
            )
        if reg_key:
            steps.append(
                PlaybookStep(
                    title_en="Inspect & Export Suspicious Registry Persistence Key",
                    title_ar="فحص وتصدير مفتاح السجل (Registry) المشبوه قبل تنظيفه",
                    risk_level="medium",
                    dry_run_command=f'reg.exe query "{reg_key}"',
                    containment_command=(
                        f'reg.exe export "{reg_key}" C:\\Temp\\localsoc_reg_backup.reg /y'
                    ),
                    rollback_command='reg.exe import C:\\Temp\\localsoc_reg_backup.reg',
                )
            )
        if "cor_profiler" in blob_low or "cor_enable_profiling" in blob_low:
            steps.append(
                PlaybookStep(
                    title_en="Inspect & Clear .NET COR_PROFILER Hijack Variables",
                    title_ar="فحص وإزالة متغيرات اختطاف .NET COR_PROFILER من البيئة",
                    risk_level="medium",
                    dry_run_command=(
                        "Get-ChildItem Env: | Where-Object Name -Match 'COR_|CORECLR_|DOTNET_'"
                    ),
                    containment_command=(
                        "reg.exe delete HKCU\\Environment /v COR_ENABLE_PROFILING /f; "
                        "reg.exe delete HKCU\\Environment /v COR_PROFILER_PATH /f"
                    ),
                    rollback_command="Write-Output 'Restore approved profiler settings from GPO'",
                )
            )
        if "bitsadmin" in blob_low:
            steps.append(
                PlaybookStep(
                    title_en="Inspect & Cancel Malicious BITS Persistence Jobs",
                    title_ar="عرض وإلغاء مهام BITS المشبوهة المستخدمة للاستمرارية",
                    risk_level="low",
                    dry_run_command="Get-BitsTransfer -AllUsers | Format-List",
                    containment_command="Get-BitsTransfer -AllUsers | Remove-BitsTransfer",
                    rollback_command="Write-Output 'Legitimate Windows Update recreates jobs'",
                )
            )
        steps.append(
            PlaybookStep(
                title_en=f"Inspect Process Lineage & Collect Forensic Snapshot on {host_safe}",
                title_ar=f"فحص شجرة العمليات وتجميد أدلة الفحص الجنائي على {host_safe}",
                risk_level="low",
                dry_run_command=(
                    f"Get-CimInstance Win32_Process | Where-Object Name -EQ '{proc}' "
                    "| Select-Object ProcessId,ParentProcessId,CommandLine"
                ),
                containment_command=(
                    f"Get-Process -Name '{proc.removesuffix('.exe')}' "
                    "-ErrorAction SilentlyContinue | Stop-Process -Confirm"
                ),
                rollback_command="Write-Output 'Restart verified service via Services.msc'",
            )
        )

    sev = (alert.severity or "medium").lower()
    priority = "p1-critical" if sev == "critical" else ("p2-high" if sev == "high" else "p3-medium")
    return ContainmentPlaybook(
        alert_id=alert.alert_id,
        platform=plat,
        priority=priority,
        title_en=f"Safe Containment Playbook — {alert.rule_title[:68]}",
        title_ar=f"خطة الاحتواء الآمن — {(alert.rule_title_ar or alert.rule_title)[:68]}",
        mitre_techniques=alert.mitre_techniques,
        steps=tuple(steps),
    )
