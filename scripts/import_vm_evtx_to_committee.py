"""Convert real VM .evtx / .jsonl captures into LocalSOC committee case JSONL files.

Uses D:\\Tools\\Chainsaw\\chainsaw\\chainsaw.exe (when given .evtx files) to dump
Windows Sysmon/Security events to JSON cleanly, groups them into LabeledCase
records, and validates exact committee invariants via validate_committee_bundle().

Usage:
  python scripts/import_vm_evtx_to_committee.py \\
      --captures-dir D:\\LocalSOC_Captures \\
      --out-dir D:\\Muharraqi\\src\\muharraqi\\soc\\datasets\\committee_vm_real
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from muharraqi.soc.benchmark_dataset import (  # noqa: E402
    LabeledCase,
    validate_committee_bundle,
)
from muharraqi.soc.log_loader import normalize_event  # noqa: E402

DEFAULT_CHAINSAW = Path(r"D:\Tools\Chainsaw\chainsaw\chainsaw.exe")


def dump_evtx_with_chainsaw(evtx_path: Path, chainsaw_exe: Path = DEFAULT_CHAINSAW) -> list[dict[str, Any]]:
    """Dump a real Windows .evtx file into structured JSON dicts using Chainsaw."""
    if not chainsaw_exe.is_file():
        raise FileNotFoundError(f"Chainsaw executable not found at {chainsaw_exe}")
    proc = subprocess.run(
        [str(chainsaw_exe), "dump", str(evtx_path), "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    raw = json.loads(proc.stdout)
    items = [raw] if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        inner = item.get("Event")
        out.append(inner if isinstance(inner, dict) else item)
    return out


def _load_capture_file(path: Path, *, chainsaw_exe: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".evtx":
        return dump_evtx_with_chainsaw(path, chainsaw_exe)
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line.strip():
            obj = json.loads(line)
            if isinstance(obj, dict):
                rows.append(obj)
    return rows


def build_cases_from_captures(
    captures_dir: Path,
    *,
    manifest_path: Path | None = None,
    chainsaw_exe: Path = DEFAULT_CHAINSAW,
) -> tuple[list[LabeledCase], list[LabeledCase], list[LabeledCase]]:
    """Convert exported VM capture files into (dev, test, atomic_original) LabeledCase lists."""
    manifest_map: dict[str, dict[str, Any]] = {}
    if manifest_path and manifest_path.is_file():
        for entry in json.loads(manifest_path.read_text(encoding="utf-8")):
            manifest_map[str(entry["file"])] = entry

    dev: list[LabeledCase] = []
    test: list[LabeledCase] = []
    atomic_orig: list[LabeledCase] = []

    files = sorted(
        p for p in captures_dir.iterdir()
        if p.is_file() and p.suffix.lower() in {".jsonl", ".evtx"}
    )
    for idx, fpath in enumerate(files, start=1):
        rows = _load_capture_file(fpath, chainsaw_exe=chainsaw_exe)
        if not rows:
            continue
        meta = manifest_map.get(fpath.name, {})
        first = rows[0]
        split = str(meta.get("split") or first.get("_split") or "test")
        scen = str(meta.get("scenario_group") or first.get("_scenario") or fpath.stem)
        is_atk = bool(meta.get("is_attack", first.get("_label_is_attack", False)))
        tech = meta.get("technique_id") or first.get("_label_technique_id") or None
        cat = str(meta.get("category") or first.get("_category") or ("vm_malicious" if is_atk else "vm_benign"))
        prof = str(meta.get("profile_id") or first.get("_profile_id") or "vm")
        source = str(meta.get("source") or ("atomic_original" if split == "atomic_original" else ("atomic_modified" if is_atk else "benign_script")))

        evs = tuple(normalize_event(r) for r in rows)
        eids = tuple(int(r.get("CaseEventId", 1001 + i)) for i, r in enumerate(rows))
        case = LabeledCase(
            case_id=f"VM-{idx:03d}",
            split=split,
            scenario_group=scen,
            source=source,
            is_attack=is_atk,
            technique_id=str(tech).upper() if tech else None,
            category=cat,
            profile_id=prof,
            events=evs,
            case_event_ids=eids,
        )
        if split == "dev":
            dev.append(case)
        elif split == "atomic_original":
            atomic_orig.append(case)
        else:
            test.append(case)
    return dev, test, atomic_orig


def _write_jsonl(path: Path, cases: list[LabeledCase]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for c in cases:
            f.write(json.dumps(c.to_dict(), ensure_ascii=False) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser(description="Import real VM EVTX/JSONL captures into LocalSOC committee JSONL format.")
    ap.add_argument("--captures-dir", type=Path, required=True)
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--out-dir", type=Path, default=ROOT / "src" / "muharraqi" / "soc" / "datasets" / "committee_vm_real")
    ap.add_argument("--chainsaw", type=Path, default=DEFAULT_CHAINSAW)
    args = ap.parse_args()

    dev, test, atomic_orig = build_cases_from_captures(
        args.captures_dir, manifest_path=args.manifest, chainsaw_exe=args.chainsaw
    )
    _write_jsonl(args.out_dir / "dev_60_cases.jsonl", dev)
    _write_jsonl(args.out_dir / "test_120_frozen_cases.jsonl", test)
    _write_jsonl(args.out_dir / "atomic_paired_original.jsonl", atomic_orig)
    rep = validate_committee_bundle(dev, test, atomic_orig, [])
    print(f"Imported: dev={len(dev)}, test={len(test)}, atomic_original={len(atomic_orig)}")
    print("Validation report:", json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
