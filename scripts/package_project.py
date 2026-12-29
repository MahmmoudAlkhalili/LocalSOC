"""Build and verify a source ZIP without runtime data, secrets or caches."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROOT_FILES = (
    "pyproject.toml", "README.md", "settings.example.json", ".gitignore",
    "conftest.py", ".env.example", "START_HERE_AR.md", "setup_windows.bat",
    "start_windows.bat",
)
SOURCE_DIRS = ("src", "tests", "Docs", "scripts")
BLOCKED_PARTS = {
    ".git", "data", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".deepeval", ".venv", "venv", "node_modules", "dist", "build", ".eggs",
}


def include(path: Path) -> bool:
    relative = path.relative_to(ROOT)
    return (
        not any(part in BLOCKED_PARTS or part.endswith(".egg-info") for part in relative.parts)
        and not any(parent.is_symlink() for parent in (path, *path.parents) if parent != ROOT)
        and path.suffix.lower() not in {".pyc", ".pyo", ".log", ".pem", ".key"}
        and not path.name.endswith("secrets.json")
        and (not path.name.startswith(".env") or path.name == ".env.example")
    )


def build(output: Path) -> None:
    sources = [ROOT / name for name in ROOT_FILES]
    for name in SOURCE_DIRS:
        sources.extend(
            path for path in (ROOT / name).rglob("*") if path.is_file() and include(path)
        )
    payloads = {}
    manifest = {}
    for source in sorted(sources):
        if not include(source):
            raise ValueError(f"Unsafe package member: {source.relative_to(ROOT)}")
        payload = source.read_bytes()
        if source.suffix == ".py":
            ast.parse(payload.decode("utf-8-sig"), filename=str(source.relative_to(ROOT)))
        if source.suffix == ".bat":
            payload = payload.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        member = "Muharraqi/" + source.relative_to(ROOT).as_posix()
        payloads[member] = payload
        manifest[member] = {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, payload in payloads.items():
            archive.writestr(name, payload)
        archive.writestr("Muharraqi/PACKAGE_MANIFEST.json", json.dumps(manifest, indent=2))
    with zipfile.ZipFile(output) as archive:
        if archive.testzip() is not None:
            raise ValueError("ZIP integrity check failed")
        for name, expected in manifest.items():
            if hashlib.sha256(archive.read(name)).hexdigest() != expected["sha256"]:
                raise ValueError(f"Archive content mismatch: {name}")
        for page in ("dashboard.html", "phone.html"):
            assert f"Muharraqi/src/muharraqi/adapters/dashboard/static/{page}" in archive.namelist()
    print(json.dumps({
        "archive": str(output.resolve()), "files": len(payloads) + 1,
        "bytes": output.stat().st_size, "verified": True,
        "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
    }))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
