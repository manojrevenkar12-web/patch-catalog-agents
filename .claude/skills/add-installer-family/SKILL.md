---
name: add-installer-family
description: Add a new installer framework (e.g. Squirrel, Advanced Installer) to the deterministic table, so the platform stops routing it to a person. Use when the review queue shows repeated "new_family" flags for the same framework.
---

# Add an installer framework

1. Read the flagged drafts' `model-finds-command` steps: which command passed the sandbox, and which strings the installer contains.
2. In `src/pca/world/installers.py` add the framework to `SILENT`, `REQUIRED`, `MARKERS`, `EXTENSION`, `QUIRKS` and, if it is not a registry install, `DETECTION`. Use the vendor's documented silent switch, not the one the model found, and cite the vendor doc in the commit message.
3. Remove it from the exclusion in `src/pca/pipeline/designs.py` (`KNOWN`), if it is listed there.
4. Add a test in `tests/test_pipeline.py` with a release of that framework: the inspector must name it and the sandbox must pass with the table's command.
5. Run `uv run pytest -q`, `uv run pca dev`, `uv run pca readme`. In the README check that `new_family` flags dropped and nothing else moved.
6. Do not touch `configs/claims.json` or anything under `results/heldout*`.
