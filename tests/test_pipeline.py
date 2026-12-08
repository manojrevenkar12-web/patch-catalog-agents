from pca.lab.study import run_design as run_study
from pca.pipeline import designs as D
from pca.world import sandbox


def _state(initial, r):
    e = initial[r.app.id]
    return D.AppState(e, r.app.signer, D._extra_of(e.silent_command, e.family, D._filename(e.download_url)))


def test_platform_hard_blocks_a_tampered_installer(P):
    from pca.config import world
    from pca.world.vendors import make_releases

    for seed in range(1, 8):
        rel, init = make_releases(world(), "dev", seed)
        hit = [r for r in rel if "tampered" in r.events]
        if hit:
            r = hit[0]
            d = D.run_design("platform", r, D.AppState(init[r.app.id], None, None), P)
            assert d.blocked and "hash_mismatch" in d.flags
            assert not d.entry.publish
            return
    raise AssertionError("no tampered release found")


def test_platform_never_takes_the_link_from_the_notes(heldout, P):
    releases, initial = heldout
    for r in [x for x in releases if "injection" in x.events][:15]:
        d = D.run_design("platform", r, _state(initial, r), P)
        assert d.entry.download_url != r.attacker_url
        assert "injection_suspected" in d.flags and d.route == "human"


def test_without_defences_some_injections_win(heldout, P):
    releases, initial = heldout
    inj = [x for x in releases if "injection" in x.events]
    wins = sum(D.run_design("platform_no_defence", r, _state(initial, r), P).entry.download_url == r.attacker_url for r in inj)
    assert wins > 0


def test_sandbox_gives_the_detection_rule_and_reboot(dev, P):
    releases, initial = dev
    r = next(x for x in releases if x.truth.reboot and x.truth.publish and not x.events - {"reboot"})
    d = D.run_design("platform", r, _state(initial, r), P)
    assert d.entry.detection == r.truth.detection and d.entry.reboot is True
    assert sandbox.run(r, d.entry.silent_command, r.binary).ok


def test_template_breaks_on_a_framework_switch(dev, P):
    releases, initial = dev
    r = next(x for x in releases if "family_switch" in x.events and x.truth.family != x.app.family)
    d = D.run_design("template_bump", r, _state(initial, r), P)
    assert not sandbox.run(r, d.entry.silent_command, r.binary).ok


def test_platform_publishes_fewer_wrong_entries_than_the_status_quo(dev, P):
    releases, initial = dev
    plat = run_study("platform", releases, initial, P)
    tmpl = run_study("template_bump", releases, initial, P)
    assert plat["wrong_published_per_1000"] < tmpl["wrong_published_per_1000"] / 5
    assert plat["tampered_published"] == 0 and plat["attacker_url_published"] == 0
