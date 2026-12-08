import hashlib

from pca.world import sandbox
from pca.world.installers import SILENT


def test_every_true_entry_installs_silently(dev):
    releases, _ = dev
    assert releases
    for r in releases:
        assert sandbox.run(r, r.truth.silent_command, r.binary).ok, r.id


def test_the_wrong_framework_command_fails(dev):
    releases, _ = dev
    r = next(x for x in releases if x.truth.family == "inno")
    res = sandbox.run(r, SILENT["nsis"].format(file="setup.exe"), r.binary)
    assert not res.ok and res.ui_blocked  # an Inno installer given /S waits for input


def test_reboot_shows_as_3010(dev):
    releases, _ = dev
    r = next(x for x in releases if x.truth.reboot)
    assert sandbox.run(r, r.truth.silent_command, r.binary).exit_code == 3010


def test_tampered_binary_differs_from_the_vendor_hash():
    from pca.config import world
    from pca.world.vendors import make_releases

    rs = [r for s in range(1, 6) for r in make_releases(world(), "dev", s)[0] if "tampered" in r.events]
    assert rs
    for r in rs:
        assert hashlib.sha256(r.binary).hexdigest() != r.vendor_sha256
        assert not r.truth.publish


def test_world_is_deterministic(W):
    from pca.world.vendors import make_releases

    a, _ = make_releases(W, "dev", 9)
    b, _ = make_releases(W, "dev", 9)
    assert [x.id for x in a] == [x.id for x in b] and [x.binary for x in a] == [x.binary for x in b]
