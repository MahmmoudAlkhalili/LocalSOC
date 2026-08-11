"""Allow ``python -m muharraqi``."""

from muharraqi.app.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
