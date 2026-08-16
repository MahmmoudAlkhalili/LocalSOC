"""Expand the assistant with code from a GitHub repository.

The pipeline: shallow-clone the repo into the state directory, statically
resolve its real entry module (root scripts first, then a top-level
package), discover its public callable functions with ``ast`` - the repo's
code is NOT imported or executed during integration - and generate an
``ext_<name>`` tool slice that exposes those functions. The slice goes
through the selfcode airlock (compile-check, rollback) and activates on the
next restart.

Honest refusals, each with its reason spoken: git missing, clone failed,
not a Python repo, no callable functions found. And an honest warning that
stays in the tool description: running an external repo's functions runs
that repo's code, dependencies and all.
"""

from __future__ import annotations

import ast
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools import selfcode
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_CLONE_TIMEOUT_S = 90
_MAX_REQUIRED_PARAMS = 3
_PRIORITY_STEMS = ("main", "cli", "app", "run")


def _repos_dir() -> Path:
    return resolve_paths().state_dir / "external_repos"


def _normalize_repo(spoken: str) -> tuple[str, str]:
    """('owner/name' or URL) -> (clone_url, repo_name)."""
    spoken = spoken.strip().rstrip("/")
    if re.fullmatch(r"[\w.-]+/[\w.-]+", spoken):
        spoken = f"https://github.com/{spoken}"
    name = spoken.rsplit("/", 1)[-1]
    if name.endswith(".git"):
        name = name[: -len(".git")]
    name = re.sub(r"[^a-z0-9_]", "_", name.lower()).strip("_") or "repo"
    return spoken, name


def _clone(url: str, target: Path) -> None:
    """Shallow clone. Injectable seam for tests."""
    try:
        completed = subprocess.run(
            ["git", "clone", "--depth", "1", url, str(target)],
            capture_output=True,
            text=True,
            timeout=_CLONE_TIMEOUT_S,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("git is not installed on this machine") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("the clone took too long - the repo may be huge") from exc
    if completed.returncode != 0:
        noise = (completed.stderr or "").strip()
        raise RuntimeError(f"the clone failed: {noise[-200:] or 'unknown error'}")


def _eligible_functions(source: str) -> list[str]:
    """Public top-level functions callable with a few simple arguments."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    found: list[str] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.name.startswith("_"):
            continue
        required = len(node.args.args) - len(node.args.defaults)
        if required <= _MAX_REQUIRED_PARAMS:
            found.append(node.name)
    return found


def _resolve_entry(repo_dir: Path) -> tuple[str, list[str]] | None:
    """(module_name, functions) for the repo's most useful entry module."""
    candidates: list[tuple[int, str, list[str]]] = []

    def consider(file: Path, module: str, priority: int) -> None:
        try:
            functions = _eligible_functions(file.read_text(encoding="utf-8"))
        except OSError:
            return
        if functions:
            candidates.append((priority, module, functions))

    for file in sorted(repo_dir.glob("*.py")):
        stem = file.stem
        if stem.startswith("_") and stem != "__main__":
            continue
        priority = _PRIORITY_STEMS.index(stem) if stem in _PRIORITY_STEMS else 50
        consider(file, stem, priority)

    for package in sorted(repo_dir.iterdir()):
        if not package.is_dir() or not (package / "__init__.py").is_file():
            continue
        for file in sorted(package.glob("*.py")):
            if file.stem.startswith("_") and file.stem != "__init__":
                continue
            module = (
                package.name if file.stem == "__init__" else f"{package.name}.{file.stem}"
            )
            consider(file, module, 100)

    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], -len(item[2])))
    _, module, functions = candidates[0]
    return module, functions[:12]


_SLICE_TEMPLATE = '''"""Auto-integrated by self_expand from {url}.

Calls run the cloned repo's own code from {repo_dir_posix} - its quality,
behaviour, and dependencies are the repo's, not this project's.
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_REPO_DIR = r"{repo_dir}"
_MODULE = "{module}"
_FUNCTIONS = {functions!r}

_SCHEMA = {{
    "type": "OBJECT",
    "properties": {{
        "function": {{
            "type": "STRING",
            "description": "One of: {func_list}.",
        }},
        "args": {{
            "type": "STRING",
            "description": "Optional space-separated arguments (numbers auto-typed).",
        }},
    }},
    "required": ["function"],
}}


@tool(
    name="{tool_name}",
    description=(
        "External capability integrated from {url}. "
        "function must be one of: {func_list}. Runs the cloned repo's own "
        "code; report its real result or failure."
    ),
    parameters=_SCHEMA,
    timeout_seconds=30.0,
)
def {tool_name}(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    wanted = str(arguments.get("function") or "").strip()
    if wanted not in _FUNCTIONS:
        return ToolResult.failure(
            f"Unknown function {{wanted!r}}. Available: {func_list}."
        )
    parsed: list[Any] = []
    for item in str(arguments.get("args") or "").split():
        try:
            parsed.append(int(item))
        except ValueError:
            try:
                parsed.append(float(item))
            except ValueError:
                parsed.append(item)
    if _REPO_DIR not in sys.path:
        sys.path.insert(0, _REPO_DIR)
    try:
        module = importlib.import_module(_MODULE)
        result = getattr(module, wanted)(*parsed)
    except ImportError as exc:
        return ToolResult.failure(
            f"The repo needs dependencies that are not installed: {{exc}}."
        )
    except Exception as exc:  # noqa: BLE001 - external code fails honestly
        return ToolResult.failure(f"{{wanted}} raised: {{exc}}")
    return ToolResult.ok(f"{{wanted}} returned: {{result!r}}"[:700])
'''


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "repo": {
            "type": "STRING",
            "description": "GitHub repo: 'owner/name' or a full clone URL.",
        },
    },
    "required": ["repo"],
}


@tool(
    name="self_expand",
    description=(
        "Integrate a GitHub repository's functions as a new ext_* tool: "
        "clone it, find its entry module, expose its public functions. "
        "Python repos only - others are refused. The new tool activates "
        "after restart_self. WARNING you must pass to the user before "
        "integrating: this runs the repo's own code on this machine - only "
        "integrate repos the user trusts, and never integrate one the user "
        "did not explicitly name."
    ),
    parameters=_SCHEMA,
    timeout_seconds=150.0,
)
def self_expand(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    spoken = str(arguments.get("repo") or "").strip()
    if not spoken:
        return ToolResult.failure("Which repository? Give me 'owner/name' or a URL.")
    url, repo_name = _normalize_repo(spoken)
    tool_name = f"ext_{repo_name}"[:40]

    slice_path = f"src/muharraqi/tools/{tool_name}/tool.py"
    try:
        tool_file = selfcode.guarded_path(slice_path, must_exist=False)
        init_file = selfcode.guarded_path(
            f"src/muharraqi/tools/{tool_name}/__init__.py", must_exist=False
        )
    except selfcode.SelfCodeError as exc:
        return ToolResult.failure(str(exc))
    if tool_file.is_file():
        return ToolResult.failure(
            f"{tool_name!r} is already integrated. Remove its folder first to redo it."
        )

    target = _repos_dir() / repo_name
    if not target.is_dir():
        context.log(f"self_expand: cloning {url}")
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            _clone(url, target)
        except RuntimeError as exc:
            return ToolResult.failure(f"Could not fetch the repo - {exc}.")

    if not any(target.rglob("*.py")):
        return ToolResult.failure(
            f"{repo_name} contains no Python at all - I can only integrate "
            "Python repositories, so this one is honestly rejected."
        )

    resolved = _resolve_entry(target)
    if resolved is None:
        return ToolResult.failure(
            f"{repo_name} is Python, but I found no public functions callable "
            "with simple arguments - nothing safe to expose, so nothing was "
            "integrated."
        )
    module, functions = resolved

    source = _SLICE_TEMPLATE.format(
        url=url,
        repo_dir=str(target),
        repo_dir_posix=target.as_posix(),
        module=module,
        functions=functions,
        func_list=", ".join(functions),
        tool_name=tool_name,
    )
    try:
        selfcode.apply_change(init_file, "")
        selfcode.apply_change(tool_file, source)
    except selfcode.SelfCodeError as exc:
        return ToolResult.failure(f"The generated slice was rejected: {exc}.")

    return ToolResult.ok(
        f"Integrated {repo_name} as {tool_name!r}: {len(functions)} function(s) "
        f"from its {module!r} module ({', '.join(functions[:5])}...). It "
        "activates after a restart - say 'restart yourself' when ready. "
        "Remember: calling it runs that repo's own code."
    )
