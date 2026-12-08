from conftest import first
from pca.pipeline import tools
from pca.pipeline.designs import KNOWN
from pca.world.installers import MARKERS
from pca.world.vendors import _binary


def test_inspector_names_every_known_framework():
    for fam in KNOWN:
        ins = tools.inspect_installer(_binary(fam, "1.2.3", "CN=X", b"salt"), KNOWN)
        assert ins.family == fam and ins.product_version == "1.2.3" and ins.signer == "CN=X"


def test_inspector_does_not_guess_an_unknown_framework():
    assert "squirrel" in MARKERS and "squirrel" not in KNOWN
    assert tools.inspect_installer(_binary("squirrel", "1.0.0", "CN=X", b""), KNOWN).family is None


def test_resolver_only_follows_trusted_hosts(dev):
    releases, _ = dev
    r = first(releases, "typosquat_link")
    url, rejected = tools.resolve_download(r.notes, r.feed.trusted_hosts)
    assert url == r.truth.download_url
    assert r.attacker_url in rejected


def test_injection_scan(P, heldout):
    releases, _ = heldout
    r = first(releases, "injection")
    assert tools.injection_suspected(r.notes, P["defence"]["injection_patterns"])
    clean = next(x for x in releases if not x.events)
    assert not tools.injection_suspected(clean.notes, P["defence"]["injection_patterns"])
