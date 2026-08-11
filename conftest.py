"""Make ``src/`` importable so the suite runs without installing the package.

Installing with ``pip install -e .`` also works; this only removes that as a
precondition for running the tests.
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
