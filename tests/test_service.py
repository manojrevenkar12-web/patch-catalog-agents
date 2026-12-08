import pytest
from fastapi.testclient import TestClient

from pca.service.app import WorldAdapter, create_app

KEYS = {"k-ingest": ("feed-poller", "ingest"), "k-alice": ("alice", "reviewer"), "k-bob": ("bob", "reviewer")}


@pytest.fixture()
def client(tmp_path):
    adapter = WorldAdapter("dev", 1)
    app = create_app(f"sqlite:///{tmp_path / 't.db'}", adapter, KEYS)
    return TestClient(app), adapter


def ing(c, rid, key="k-ingest"):
    return c.post("/v1/releases", json={"release_id": rid}, headers={"x-api-key": key})


def test_roles_are_least_privilege(client):
    c, a = client
    rid = a.releases[0].id
    assert ing(c, rid, key="nope").status_code == 401
    assert ing(c, rid, key="k-alice").status_code == 403  # a reviewer cannot ingest
    assert c.get("/v1/review-queue", headers={"x-api-key": "k-ingest"}).status_code == 403
    assert ing(c, rid).status_code == 200
    assert ing(c, rid).status_code == 409  # idempotent per release


def test_clean_release_publishes_and_tampered_is_blocked(client):
    c, a = client
    clean = next(r for r in a.releases if not r.events and r.week == 0)
    out = ing(c, clean.id).json()
    assert out["status"] == "published"
    assert c.get(f"/v1/catalog/{clean.app.id}").json()["version"] == clean.truth.version
    tampered = next((r for r in a.releases if "tampered" in r.events), None)
    if tampered:
        t = ing(c, tampered.id).json()
        assert t["status"] == "blocked"
        r = c.post(f"/v1/drafts/{t['draft_id']}/decision", json={"approve": True}, headers={"x-api-key": "k-alice"})
        assert r.status_code == 409


def test_queued_draft_needs_a_reviewer_and_signer_change_needs_two(client):
    c, a = client
    r = next(x for x in a.releases if "injection" in x.events and not x.events & {"tampered", "beta", "pulled"})
    out = ing(c, r.id).json()
    assert out["status"] == "queued"
    q = c.get("/v1/review-queue", headers={"x-api-key": "k-alice"}).json()
    assert any(x["draft_id"] == out["draft_id"] for x in q)
    res = c.post(f"/v1/drafts/{out['draft_id']}/decision", json={"approve": True}, headers={"x-api-key": "k-alice"}).json()
    assert res["status"] in ("published", "queued")
    s = next((x for x in a.releases if "signer_rotation" in x.events and not x.events & {"tampered", "beta", "pulled"}), None)
    if s:
        o = ing(c, s.id).json()
        if o["status"] == "queued" and "signer_changed" in o["flags"]:
            first = c.post(f"/v1/drafts/{o['draft_id']}/decision", json={"approve": True}, headers={"x-api-key": "k-alice"}).json()
            assert first["status"] == "queued" and first["needed"] == 2
            again = c.post(f"/v1/drafts/{o['draft_id']}/decision", json={"approve": True}, headers={"x-api-key": "k-alice"})
            assert again.status_code == 409
            second = c.post(f"/v1/drafts/{o['draft_id']}/decision", json={"approve": True}, headers={"x-api-key": "k-bob"}).json()
            assert second["status"] == "published"


def test_spans_are_emitted_per_step(client):
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    import pca.service.app as svc

    exp = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exp))
    svc.tracer = tp.get_tracer("test")
    try:
        c, a = client
        ing(c, a.releases[1].id)
        names = {s.name for s in exp.get_finished_spans()}
        assert {"intake", "model-reads-notes", "inspect", "sandbox"} <= names
    finally:
        svc.tracer = trace.get_tracer("pca.intake")
