"""Materialize the 180-case committee dataset JSONLs + 30 categorized benign VM .ps1 scripts."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from muharraqi.soc.benchmark_dataset import (  # noqa: E402
    COMMITTEE_DATASET_DIR,
    OPERATIONAL_PROFILES,
    _BENIGN_SCRIPTS,
    build_and_save_committee_datasets,
)

VM_SCRIPTS_DIR = ROOT / "scripts" / "benign_vm_scripts"


def main() -> None:
    report = build_and_save_committee_datasets(COMMITTEE_DATASET_DIR)
    print("Dataset integrity:", json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    if not report.ok:
        raise SystemExit(1)

    VM_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    # Remove stale templates from previous dataset revisions so exactly 30 remain.
    for old in VM_SCRIPTS_DIR.rglob("*.ps1"):
        old.unlink()
    manifest: list[dict[str, object]] = []
    for fam_id, cat, split, eid, image, cmd_tpl, parent in _BENIGN_SCRIPTS:
        cat_dir = VM_SCRIPTS_DIR / cat
        cat_dir.mkdir(parents=True, exist_ok=True)
        ps1_path = cat_dir / f"{fam_id}.ps1"
        body = (
            f"# LocalSOC Benign Lab Script (Safe, Non-Destructive Template)\n"
            f"# Family ID : {fam_id}\n"
            f"# Category  : {cat}\n"
            f"# Split     : {split} (keep all 3 operational profiles in the SAME split)\n"
            f"# Sysmon EID: {eid} | Parent: {parent}\n"
            f"param(\n"
            f"    [ValidateSet('p1_std_biz','p2_adm_biz','p3_svc_off')]\n"
            f"    [string]$Profile = 'p1_std_biz'\n"
            f")\n"
            f"$ErrorActionPreference = 'Continue'\n"
            f"$cmd = @'\n{cmd_tpl}\n'@ -replace '\\{{p\\}}', $Profile\n"
            f"Write-Host \"[LocalSOC Benign][$Profile] Family={fam_id} Category={cat}\"\n"
            f"Write-Host \"Planned command: $cmd\"\n"
            f"# NOTE: Review and uncomment only inside an isolated host-only Windows VM snapshot.\n"
        )
        ps1_path.write_text(body, encoding="utf-8")
        manifest.append(
            {
                "family_id": fam_id,
                "category": cat,
                "split": split,
                "script_path": str(ps1_path.relative_to(ROOT)),
                "profiles": [p["profile_id"] for p in OPERATIONAL_PROFILES],
                "expected_event_id": eid,
                "image": image,
            }
        )

    (VM_SCRIPTS_DIR / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    readme = (
        "# سكربتات النشاط الحميد المصنّفة (30 سكربت × 3 ملفات تشغيل = 90 حالة)\n\n"
        "موزعة بالتساوي على 5 فئات (6 سكربتات في كل فئة: 2 للتطوير dev + 4 للاختبار test):\n"
        "1. `sys_admin_maintenance` — إدارة وصيانة النظام\n"
        "2. `it_automation_scripting` — أتمتة تكنولوجيا المعلومات والسكربتات\n"
        "3. `account_identity_mgmt` — إدارة الحسابات والهويات\n"
        "4. `transfer_archive_diagnostics` — نقل الملفات والأرشفة والتشخيص\n"
        "5. `user_developer_workflows` — سير عمل المستخدمين والمطورين\n\n"
        "كل سكربت يُنفّذ عبر 3 ملفات تشغيل (`p1_std_biz`، `p2_adm_biz`، `p3_svc_off`) داخل "
        "الآلة الافتراضية المعزولة فقط، مع إبقاء التشغيلات الثلاثة في نفس القسم (dev أو test).\n"
    )
    (VM_SCRIPTS_DIR / "README_AR.md").write_text(readme, encoding="utf-8")
    print(f"Generated {len(manifest)} safe VM benign .ps1 templates in {VM_SCRIPTS_DIR}")


if __name__ == "__main__":
    main()
