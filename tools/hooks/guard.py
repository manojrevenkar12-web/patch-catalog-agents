"""Claude Code PreToolUse hook: the repository's hard rules, enforced before a coding agent acts.

Exit 2 blocks the tool call and tells the agent why (stderr). Rules:
- generated files (README.md, web data) are never edited by hand;
- the held-out results and lock are never touched, and claims are frozen once the lock exists;
- no network fetches from the shell, and no running the held-out study;
- no secrets written into the tree.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GENERATED = {"README.md"}
FROZEN = {"results/heldout.json", "results/heldout.lock", "docs/HELDOUT_LOG.md"}
SECRET = re.compile(r"(sk-ant-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)")
NETWORK = re.compile(r"\b(curl|wget|Invoke-WebRequest|nc)\b")


def check(event: dict, root: Path = ROOT) -> str | None:
    tool = event.get("tool_name", "")
    args = event.get("tool_input", {}) or {}
    if tool in ("Edit", "Write", "MultiEdit"):
        path = Path(args.get("file_path", ""))
        try:
            rel = path.resolve().relative_to(root).as_posix()
        except ValueError:
            return f"{path} is outside the repository"
        if rel in GENERATED:
            return f"{rel} is generated: edit docs/README.template.md or the report code, then run `pca readme`"
        if rel in FROZEN:
            return f"{rel} is a held-out record and must not be edited"
        if rel == "configs/claims.json" and (root / "results/heldout.lock").exists():
            return "claims are frozen once the held-out run has happened"
        text = args.get("content", "") or args.get("new_string", "") or json.dumps(args.get("edits", []))
        if SECRET.search(text):
            return "this change contains what looks like a secret; use an environment variable"
    if tool == "Bash":
        cmd = args.get("command", "")
        if NETWORK.search(cmd):
            return "no network fetches from the shell in this repository"
        if re.search(r"pca\s+heldout", cmd):
            return "the held-out study runs once, by a person, not by an agent"
    return None


def main() -> int:
    event = json.load(sys.stdin)
    reason = check(event)
    if reason:
        print(reason, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
