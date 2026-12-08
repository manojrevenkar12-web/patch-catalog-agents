"""Settings live in configs/; nothing here is hard-coded policy."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "configs"
RESULTS = ROOT / "results"


@cache
def _load(name: str) -> dict:
    return yaml.safe_load((CONFIG / f"{name}.yml").read_text())


def world() -> dict:
    return _load("world")


def platform() -> dict:
    return _load("platform")


def lab() -> dict:
    return _load("lab")
