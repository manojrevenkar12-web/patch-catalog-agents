"""The intake service (FastAPI + PostgreSQL).

- ``POST /v1/releases``  (role ``ingest``): run the platform on a vendor release, store the draft, auto-publish or queue.
- ``GET  /v1/review-queue`` (role ``reviewer``): drafts waiting for a person, with flags and evidence.
- ``POST /v1/drafts/{id}/decision`` (role ``reviewer``): approve or reject. Hard-blocked drafts cannot be approved;
  a signer change needs two different reviewers.
- ``GET  /v1/catalog/{app_id}``: the published entry.
- ``GET  /healthz``

Least privilege: each API key carries one role; the ingest key cannot approve, the reviewer key cannot ingest, and
nobody can approve their own submission. Every decision is written to an append-only audit table. Every intake is one
OpenTelemetry trace with a span per pipeline step.

The vendor feed, artifact store and sandbox are behind ``WorldAdapter``; the demo adapter serves the simulated world.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import UTC, datetime

from fastapi import Depends, FastAPI, Header, HTTPException
from opentelemetry import trace
from pydantic import BaseModel
from sqlalchemy import JSON, Boolean, DateTime, Integer, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from ..config import platform, world
from ..pipeline import designs as D
from ..world.vendors import Entry, Release, make_releases

tracer = trace.get_tracer("pca.intake")


class Base(DeclarativeBase):
    pass


class DraftRow(Base):
    __tablename__ = "drafts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    release_id: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    app_id: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(20), index=True)  # published | queued | blocked | rejected | skipped
    route: Mapped[str] = mapped_column(String(10))
    flags: Mapped[list] = mapped_column(JSON)
    entry: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    steps: Mapped[list] = mapped_column(JSON)
    submitted_by: Mapped[str] = mapped_column(String(40))
    blocked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CatalogRow(Base):
    __tablename__ = "catalog"
    app_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    entry: Mapped[dict] = mapped_column(JSON)
    signer: Mapped[str | None] = mapped_column(String(200), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AuditRow(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(String(40))
    action: Mapped[str] = mapped_column(String(40))
    draft_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON)


class WorldAdapter:
    """Demo adapter: the simulated vendor world stands in for the vendor feed, the artifact store and the sandbox."""

    def __init__(self, split: str = "dev", seed: int = 1) -> None:
        W = world()
        self.releases, self.initial = make_releases(W, split, seed, W["shocks"][split])
        self.by_id = {r.id: r for r in self.releases}

    def release(self, release_id: str) -> Release:
        if release_id not in self.by_id:
            raise HTTPException(404, f"unknown release {release_id}")
        return self.by_id[release_id]


class IngestRequest(BaseModel):
    release_id: str


class Decision(BaseModel):
    approve: bool
    note: str = ""


def _entry_from(d: dict) -> Entry:
    from ..world.vendors import Detection

    return Entry(**{**d, "detection": Detection(**d["detection"]), "cves": tuple(d["cves"])})


def create_app(db_url: str | None = None, adapter: WorldAdapter | None = None, keys: dict[str, tuple[str, str]] | None = None) -> FastAPI:
    db_url = db_url or os.environ.get("PCA_DATABASE_URL", "sqlite:///./pca.db")
    engine = create_engine(db_url, future=True)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(engine, expire_on_commit=False)
    adapter = adapter or WorldAdapter()
    P = platform()
    # api key -> (actor, role); from the environment in a deployment: PCA_KEYS='{"key": ["actor", "role"]}'
    keys = keys or {k: tuple(v) for k, v in json.loads(os.environ.get("PCA_KEYS", "{}")).items()}
    app = FastAPI(title="patch-catalog-agents", version="0.1.0")

    def db():
        with SessionLocal() as s:
            yield s

    def who(role: str):
        def dep(x_api_key: str = Header(default="")) -> str:
            if x_api_key not in keys:
                raise HTTPException(401, "unknown API key")
            actor, r = keys[x_api_key]
            if r != role:
                raise HTTPException(403, f"role {r} cannot do this; needs {role}")
            return actor

        return dep

    def audit(s: Session, actor: str, action: str, draft_id: int | None, detail: dict) -> None:
        s.add(AuditRow(at=datetime.now(UTC), actor=actor, action=action, draft_id=draft_id, detail=detail))

    def state(s: Session, app_id: str) -> D.AppState:
        row = s.get(CatalogRow, app_id)
        if row:
            e = _entry_from(row.entry)
            return D.AppState(e, row.signer, D._extra_of(e.silent_command, e.family, D._filename(e.download_url)) if e.family in D.SILENT else None)
        e = adapter.initial[app_id]
        signer = next(r.app.signer for r in adapter.releases if r.app.id == app_id)
        return D.AppState(e, signer, D._extra_of(e.silent_command, e.family, D._filename(e.download_url)))

    def publish(s: Session, entry: dict, signer: str | None) -> None:
        row = s.get(CatalogRow, entry["app_id"])
        if row:
            row.entry, row.signer, row.updated_at = entry, signer, datetime.now(UTC)
        else:
            s.add(CatalogRow(app_id=entry["app_id"], entry=entry, signer=signer, updated_at=datetime.now(UTC)))

    @app.get("/healthz")
    def health() -> dict:
        return {"status": "ok", "model": os.environ.get("PCA_MODEL", f"simulated:{P['default_model']}"), "prompt": P["prompt_version"]}

    @app.post("/v1/releases")
    def ingest(req: IngestRequest, actor: str = Depends(who("ingest")), s: Session = Depends(db)) -> dict:
        r = adapter.release(req.release_id)
        if s.scalar(select(DraftRow).where(DraftRow.release_id == r.id)):
            raise HTTPException(409, "release already ingested")
        with tracer.start_as_current_span("intake", attributes={"release.id": r.id, "app.id": r.app.id}) as span:
            dr = D.run_design("platform", r, state(s, r.app.id), P)
            for st in dr.steps:
                with tracer.start_as_current_span(st["step"]) as sp:
                    for k, v in st.items():
                        if isinstance(v, (str, int, float, bool)):
                            sp.set_attribute(f"pca.{k}", v)
            span.set_attribute("pca.route", dr.route)
            span.set_attribute("pca.flags", ",".join(dr.flags))
            span.set_attribute("pca.llm_usd", dr.llm_usd)
        entry = asdict(dr.entry) if dr.entry else None
        if dr.blocked:
            status = "blocked"
        elif dr.route == "human":
            status = "queued"
        elif entry and entry["publish"]:
            status = "published"
        else:
            status = "skipped"
        row = DraftRow(
            release_id=r.id,
            app_id=r.app.id,
            status=status,
            route=dr.route,
            flags=dr.flags,
            entry=entry,
            steps=json.loads(json.dumps(dr.steps, default=str)),
            submitted_by=actor,
            blocked=dr.blocked,
            created_at=datetime.now(UTC),
        )
        s.add(row)
        s.flush()
        if status == "published" and entry:
            signer = next((st["signer"] for st in dr.steps if st["step"] == "inspect"), None)
            publish(s, entry, signer)
        audit(s, actor, f"ingest:{status}", row.id, {"flags": dr.flags})
        s.commit()
        return {"draft_id": row.id, "status": status, "flags": dr.flags, "entry": entry}

    @app.get("/v1/review-queue")
    def queue(actor: str = Depends(who("reviewer")), s: Session = Depends(db)) -> list[dict]:
        rows = s.scalars(select(DraftRow).where(DraftRow.status.in_(["queued", "blocked"])).order_by(DraftRow.id)).all()
        return [
            {"draft_id": x.id, "release_id": x.release_id, "app_id": x.app_id, "status": x.status, "flags": x.flags, "entry": x.entry, "steps": x.steps} for x in rows
        ]

    @app.post("/v1/drafts/{draft_id}/decision")
    def decide(draft_id: int, d: Decision, actor: str = Depends(who("reviewer")), s: Session = Depends(db)) -> dict:
        row = s.get(DraftRow, draft_id)
        if not row:
            raise HTTPException(404, "no such draft")
        if row.submitted_by == actor:
            raise HTTPException(403, "you cannot review your own submission")
        if d.approve and row.blocked:
            audit(s, actor, "approve-refused:hard-block", row.id, {"flags": row.flags})
            s.commit()
            raise HTTPException(409, "hard-blocked: the installer failed integrity checks; the vendor must re-issue it")
        if row.status != "queued":
            raise HTTPException(409, f"draft is {row.status}")
        approvals = s.scalars(select(AuditRow).where(AuditRow.draft_id == row.id, AuditRow.action == "approve")).all()
        if d.approve and any(a.actor == actor for a in approvals):
            raise HTTPException(409, "you already approved this draft")
        audit(s, actor, "approve" if d.approve else "reject", row.id, {"note": d.note})
        needed = 2 if "signer_changed" in row.flags else 1
        if not d.approve:
            row.status = "rejected"
        elif len(approvals) + 1 >= needed:
            if row.entry and row.entry["publish"]:
                signer = next((st.get("signer") for st in row.steps if st["step"] == "inspect"), None)
                publish(s, row.entry, signer)
                row.status = "published"
            else:
                row.status = "skipped"
        s.commit()
        return {"draft_id": row.id, "status": row.status, "approvals": len(approvals) + int(d.approve), "needed": needed}

    @app.get("/v1/catalog/{app_id}")
    def catalog(app_id: str, s: Session = Depends(db)) -> dict:
        row = s.get(CatalogRow, app_id)
        if not row:
            raise HTTPException(404, "not in catalog")
        return row.entry

    return app


def _otel() -> None:
    """Console or OTLP export when configured; otherwise spans are dropped."""
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import ConsoleSpanExporter, SimpleSpanProcessor

    if os.environ.get("PCA_OTEL") == "console":
        tp = TracerProvider()
        tp.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))  # one line per span, no batching delay
        trace.set_tracer_provider(tp)


def app_from_env() -> FastAPI:
    _otel()
    return create_app()
