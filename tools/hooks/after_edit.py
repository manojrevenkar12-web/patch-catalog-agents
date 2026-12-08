"""Claude Code PostToolUse hook: lint the Python file the agent just changed and hand the findings back to it."""

from __future__ import annotations

import json
import subprocess
import sys


def main() -> int:
    event = json.load(sys.stdin)
    path = (event.get("tool_input") or {}).get("file_path", "")
    if not path.endswith(".py"):
        return 0
    res = subprocess.run(["ruff", "check", "--quiet", path], capture_output=True, text=True)
    if res.returncode:
        print(res.stdout or res.stderr, file=sys.stderr)
        return 2  # the agent sees the lint errors and fixes them before moving on
    return 0


if __name__ == "__main__":
    sys.exit(main())
