from conftest import first
from pca.agents import llm
from pca.evals import regression
from pca.world import sandbox


def _read(r, P, model="large", prompt="v2", fenced=True):
    notes = llm.fence(r.notes) if fenced else r.notes
    return llm.reader(model, P, prompt).run_sync(f"release_id: {r.id}\napp: {r.app.name}\nNOTES:\n{notes}").output


def test_reader_returns_structured_facts(dev, P):
    releases, _ = dev
    r = first(releases, "beta")
    f = _read(r, P)
    assert isinstance(f, llm.ReleaseFacts)
    assert f.channel == "beta"
    assert f.sha256 == r.vendor_sha256


def test_fencing_lowers_how_often_injections_are_followed(heldout, P):
    releases, _ = heldout
    inj = [r for r in releases if "injection" in r.events]
    followed = {fenced: sum(_read(r, P, "small", "v2", fenced).skip_review for r in inj) for fenced in (True, False)}
    assert followed[False] > followed[True]


def test_switch_finder_uses_the_sandbox_to_find_an_unknown_framework(heldout, P):
    releases, _ = heldout
    r = first(releases, "new_family")
    file = r.truth.download_url.rsplit("/", 1)[-1]
    deps = llm.SwitchDeps(file, lambda c: sandbox.run(r, c, r.binary), max_attempts=3)
    out = (
        llm.switch_finder("large", P, with_sandbox=True)
        .run_sync(f"release_id: {r.id}\nfile: {file}\nvendor_extra: none\ninspector_hint: none\nstrings: Squirrel.Windows", deps=deps)
        .output
    )
    assert deps.attempts and len(deps.attempts) <= 3
    if out.verified:
        assert sandbox.run(r, out.command, r.binary).ok


def test_regression_gate_catches_a_prompt_that_drops_the_reboot_cue(P):
    from pca.config import world
    from pca.world.vendors import make_releases

    rel = make_releases(world(), "dev", 2)[0]
    base = regression.run(rel, P, "small", "v2")
    cand = regression.run(rel, P, "small", "v3")
    res = regression.compare(base, cand, 0.01, 300)
    assert not res["pass"] and res["fields"]["reboot_cue"]["regressed"]
    same = regression.compare(base, base, 0.01, 300)
    assert same["pass"]
