"""Expand the assistant with code from a GitHub repository - via Claude Code.

The owner's flow: give the link; the assistant opens a terminal in the
project, clones the repo, opens Claude Code and asks it to integrate the
feature, and restarts once Claude confirms. This tool does the first, fast,
deterministic part itself - normalise the link, shallow-clone into the state
directory with honest errors (no git, clone failed, already cloned) - and
delegates the judgement-heavy part, the actual integration as an ``ext_*``
tool slice, to Claude through :mod:`muharraqi.tools.claude_code`.

The warning stays in the tool description and must reach the user: an
integrated repository's functions run that repository's code on this
machine. Only repos the owner trusts and explicitly named.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from muharraqi.config.paths import resolve_paths
from muharraqi.core.tools import ToolResult
from muharraqi.tools import claude_code
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

_CLONE_TIMEOUT_S = 90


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


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "repo": {
            "type": "STRING",
            "description": "GitHub repo: 'owner/name' or a full clone URL.",
        },
        "feature": {
            "type": "STRING",
            "description": (
                "Optional: what the user wants from this repo, in their words "
                "(e.g. 'its currency conversion'). Empty means integrate what is useful."
            ),
        },
        "restart": {
            "type": "STRING",
            "description": "'no' to skip the automatic restart after Claude finishes.",
        },
    },
    "required": ["repo"],
}


@tool(
    name="self_expand",
    description=(
        "Integrate a GitHub repository into yourself: the repo is cloned, then "
        "Claude Code opens in a terminal at the project and integrates it as a "
        "new ext_* tool with tests; you restart automatically once Claude "
        "confirms (restart='no' to skip). WARNING you must pass to the user "
        "before integrating: this runs the repo's own code on this machine - "
        "only integrate repos the user trusts, and never one the user did not "
        "explicitly name."
    ),
    parameters=_SCHEMA,
    timeout_seconds=120.0,
)
def self_expand(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    spoken = str(arguments.get("repo") or "").strip()
    if not spoken:
        return ToolResult.failure("Which repository? I need 'owner/name' or a GitHub link.")
    feature = str(arguments.get("feature") or "").strip()
    restart = str(arguments.get("restart") or "yes").strip().lower() not in ("no", "false", "0")

    url, name = _normalize_repo(spoken)
    target = _repos_dir() / name
    if target.is_dir() and any(target.iterdir()):
        context.log(f"self_expand: {name} already cloned, reusing it")
    else:
        context.log(f"self_expand: cloning {url}")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            _clone(url, target)
        except RuntimeError as exc:
            return ToolResult.failure(f"I could not clone {url}: {exc}")

    what = f"the ext_{name} tool from {name}"
    wanted = f"The user wants: {feature}\n" if feature else ""
    task = (
        f"The GitHub repository {url} has been cloned to {target} (shallow).\n"
        f"{wanted}"
        "Study it and integrate its useful functionality into Muharraqi as a new "
        f"tool slice named 'ext_{name}' at src/muharraqi/tools/ext_{name}/ with "
        "tests. Import or call the cloned code from its folder; do NOT copy the "
        "whole repo into the tree. If the repo is not Python, has nothing a "
        "voice assistant can usefully call, or cannot be integrated safely, "
        "change NOTHING and say exactly why in the SUMMARY line. Run the gate "
        "before finishing."
    )

    def on_done(outcome: claude_code.Outcome) -> None:
        claude_code.finish(context.alert, outcome, what=what, restart=restart)

    try:
        job = claude_code.start_job("expand", what, task, on_done)
    except RuntimeError as exc:
        return ToolResult.failure(str(exc))
    context.log(f"self_expand: delegated {what} to Claude Code (job {job.id})")
    tail = " and restart to activate it" if restart else ""
    return ToolResult.ok(
        f"Cloned {name}. Claude Code is now integrating it in a terminal window at "
        f"the project. I will tell you when it confirms{tail}."
    )
