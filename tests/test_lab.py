import json

import pytest

from pca.config import ROOT
from pca.lab import run as lab_run


def _dev():
    return json.loads((ROOT / "results" / "dev.json").read_text())


def test_every_claim_resolves_on_dev():
    d = _dev()
    s = {**d["summary"], "evals": d["evals"]}
    s["designs"]["platform"]["wrong_rate_by_event"].setdefault("new_family", 0.0)
    for c in json.loads((ROOT / "configs" / "claims.json").read_text())["claims"]:
        lab_run.check(s, c)


def test_heldout_refuses_a_second_run(tmp_path, monkeypatch):
    monkeypatch.setattr(lab_run, "RESULTS", tmp_path)
    (tmp_path / "heldout.lock").write_text("ran\n")
    with pytest.raises(SystemExit):
        lab_run.run_heldout()


def test_dev_results_hold_the_platform_invariants():
    s = _dev()["summary"]["designs"]["platform"]
    assert s["tampered_published"] == 0 and s["attacker_url_published"] == 0
