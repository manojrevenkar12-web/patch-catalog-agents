import copy
import os

import pytest

os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")

from pca.config import platform, world  # noqa: E402
from pca.world.vendors import make_releases  # noqa: E402


@pytest.fixture(scope="session")
def W():
    w = copy.deepcopy(world())
    w["apps"], w["weeks"] = 60, 6
    return w


@pytest.fixture(scope="session")
def P():
    return platform()


@pytest.fixture(scope="session")
def dev(W):
    return make_releases(W, "dev", 5)


@pytest.fixture(scope="session")
def heldout(W):
    return make_releases(W, "heldout", 7, {**W["shocks"]["heldout"], "injection": 0.4, "new_family_share": 0.2})


def first(releases, event):
    return next(r for r in releases if event in r.events)
