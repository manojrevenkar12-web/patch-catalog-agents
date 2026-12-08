# SKILLS.md

Repeatable tasks in this repository. The Claude Code versions live in `.claude/skills/`.

| Task | Skill | When |
|---|---|---|
| Add an installer framework to the deterministic table | `.claude/skills/add-installer-family` | The queue shows repeated `new_family` flags for one framework |
| Gate a prompt or model change | `.claude/skills/gate-a-prompt-change` | Before merging any change to the reader prompt or model |
| Prepare a reviewer's decision | `.claude/skills/review-a-draft` | Someone asks about a queued draft |

## Run the held-out quarters (a person, once)

1. Check `configs/claims.json` is final and committed.
2. `uv run pca heldout`, then `uv run pca readme`.
3. Commit `results/heldout.json`, `results/heldout.lock`, `docs/HELDOUT_LOG.md` and the README together.
