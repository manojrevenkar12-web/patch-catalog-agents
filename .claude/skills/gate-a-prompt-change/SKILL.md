---
name: gate-a-prompt-change
description: Decide whether a change to the notes-reader prompt or model can ship. Use before merging any edit to src/pca/agents/llm.py instructions or configs/platform.yml prompts/models.
---

# Gate a prompt or model change

1. Add the candidate as a new prompt version in `configs/platform.yml` (`prompts:`); never edit a version that has shipped.
2. Run `uv run pca eval --baseline <current> --candidate <new>` (add `--candidate-model large` for a model change).
3. Read every field. The change ships only if the command exits 0: no field dropped by more than `regression.max_drop` with its 95% interval below zero.
4. If a field regressed, report which one, the before/after numbers and three release ids where it went wrong; do not loosen `max_drop` to make it pass.
5. If it passes, set `prompt_version` in `configs/platform.yml`, run `uv run pca dev` and `uv run pca readme`, and put the eval output in the pull request.
