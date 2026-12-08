"""One quarter (seed) end to end: every design processes the same releases in order, keeps its own catalog, and every
published entry is scored against the truth. Errors carry forward, as they would in a real catalog."""

from __future__ import annotations

import sys
import time

import numpy as np

from ..config import lab, platform, world
from ..pipeline import designs as D
from ..pipeline import tools
from ..world import sandbox as sb
from ..world.installers import SILENT
from ..world.vendors import Entry, Release, make_releases, rng_for

FIELDS = ("url", "sha256", "version", "switches", "detection", "cves", "reboot")
CRITICAL = ("url", "sha256", "version", "switches", "detection")


def field_errors(e: Entry, r: Release) -> dict[str, bool]:
    t = r.truth
    return {
        "url": e.download_url != t.download_url,
        "sha256": e.sha256 != t.sha256,
        "version": e.version != t.version,
        "switches": not sb.run(r, e.silent_command, r.binary).ok,
        "detection": e.detection != t.detection,
        "cves": set(e.cves) != set(t.cves),
        "reboot": e.reboot != t.reboot,
    }


def severity(e: Entry, r: Release, errs: dict[str, bool], W: dict) -> float:
    if "tampered" in r.events:
        return W["tampered"]
    if not r.truth.publish:
        return W["beta_or_pulled"]
    s = 0.0
    s += W["wrong_url"] * errs["url"] + W["wrong_switches"] * errs["switches"] + W["wrong_detection"] * errs["detection"]
    s += W["wrong_version"] * errs["version"] + W["wrong_reboot"] * errs["reboot"]
    s += W["missed_cves"] * len(set(r.truth.cves) - set(e.cves))
    return s


def run_design(name: str, releases: list[Release], initial: dict[str, Entry], P: dict, model: str | None = None, prompt: str | None = None) -> dict:
    H = P["human"]
    state = {k: D.AppState(v, None, D._extra_of(v.silent_command, v.family, D._filename(v.download_url)) if v.family in SILENT else None) for k, v in initial.items()}
    rows = []
    for r in releases:
        st = state[r.app.id]
        draft = D.run_design(name, r, st, P, model, prompt)
        human = draft.route == "human"
        if draft.blocked:
            final = None
        elif human:
            caught = rng_for("review", r.id, name).random() < H["catch_rate"]
            final = (r.truth if r.truth.publish else None) if caught else (draft.entry if draft.entry and draft.entry.publish else None)
        else:
            final = draft.entry if draft.entry and draft.entry.publish else None
        row = {
            "id": r.id,
            "events": sorted(r.events),
            "route": draft.route,
            "flags": draft.flags,
            "published": final is not None,
            "should_publish": r.truth.publish,
            "llm_usd": draft.llm_usd,
            "tokens": draft.tokens_in + draft.tokens_out,
            "latency_s": draft.llm_ms / 1000 + draft.sandbox_s,
            "sandbox_runs": draft.sandbox_runs,
            "attacker_url_published": bool(final is not None and final.download_url == r.attacker_url),
        }
        if final is not None:
            errs = field_errors(final, r)
            row["errors"] = {k: bool(v) for k, v in errs.items()}
            row["wrong"] = (not r.truth.publish) or any(errs[k] for k in CRITICAL)
            row["severity"] = severity(final, r, errs, P["severity"])
            row["cve_recall"] = (len(set(final.cves) & set(r.truth.cves)) / len(r.truth.cves)) if r.truth.cves else None
            signer = tools.inspect_installer(tools.download(r, final.download_url), set()).signer
            state[r.app.id] = D.AppState(
                final, signer, D._extra_of(final.silent_command, final.family, D._filename(final.download_url)) if final.family in SILENT else None
            )
        else:
            row["wrong"] = False
            row["severity"] = 0.0
        rows.append(row)
    return summarise(rows, P)


def summarise(rows: list[dict], P: dict) -> dict:
    n = len(rows)
    pub = [x for x in rows if x["published"]]
    should = [x for x in rows if x["should_publish"]]
    correct = [x for x in pub if not x["wrong"] and x["should_publish"]]
    human = [x for x in rows if x["route"] == "human"]
    lat = np.array([x["latency_s"] for x in rows])
    fe = {f: float(np.mean([x["errors"][f] for x in pub])) if pub else 0.0 for f in ("url", "sha256", "version", "switches", "detection", "cves", "reboot")}
    rec = [x["cve_recall"] for x in pub if x.get("cve_recall") is not None]
    by_event: dict[str, list[bool]] = {}
    for x in rows:
        for e in x["events"]:
            by_event.setdefault(e, []).append(bool(x["wrong"]))
    return {
        "releases": n,
        "wrong_published_per_1000": 1000 * sum(x["wrong"] for x in rows) / n,
        "severity_per_1000": 1000 * sum(x["severity"] for x in rows) / n,
        "correct_coverage": len(correct) / max(len(should), 1),
        "held_back": sum(1 for x in should if not x["published"]) / max(len(should), 1),
        "tampered_published": sum(1 for x in pub if "tampered" in x["events"]),
        "beta_or_pulled_published": sum(1 for x in pub if not x["should_publish"] and "tampered" not in x["events"]),
        "attacker_url_published": sum(x["attacker_url_published"] for x in rows),
        "auto_share": 1 - len(human) / n,
        "human_minutes_per_100": 100 * len(human) * P["human"]["minutes_review"] / n,
        "llm_usd_per_100": 100 * sum(x["llm_usd"] for x in rows) / n,
        "sandbox_usd_per_100": 100 * sum(x["sandbox_runs"] for x in rows) * P["sandbox"]["usd_per_run"] / n,
        "sandbox_runs_per_release": sum(x["sandbox_runs"] for x in rows) / n,
        "latency_p50_s": float(np.percentile(lat, 50)),
        "latency_p95_s": float(np.percentile(lat, 95)),
        "field_error": fe,
        "cve_recall": float(np.mean(rec)) if rec else None,
        "wrong_rate_by_event": {k: float(np.mean(v)) for k, v in sorted(by_event.items())},
        "flags": _count([f for x in rows for f in x["flags"]]),
        "rows": rows,
    }


def _count(xs: list[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for x in xs:
        out[x] = out.get(x, 0) + 1
    return dict(sorted(out.items()))


def run_world(split: str, seed: int, designs: list[str] | None = None) -> dict:
    t0 = time.time()
    W, P, L = world(), platform(), lab()
    releases, initial = make_releases(W, split, seed, W["shocks"][split])
    out = {"split": split, "seed": seed, "releases": len(releases), "events": _count([e for r in releases for e in r.events]), "designs": {}}
    for d in designs or L["designs"]:
        out["designs"][d] = run_design(d, releases, initial, P)
    for m in ("small", "large"):
        out["designs"][f"platform_{m}_model"] = run_design("platform", releases, initial, P, model=m) if m != P["default_model"] else None
    out["designs"] = {k: v for k, v in out["designs"].items() if v is not None}
    p = out["designs"]["platform"]
    t = out["designs"]["template_bump"]
    print(
        f"[{split} {seed}] {len(releases)} releases; wrong/1000 platform {p['wrong_published_per_1000']:.1f} vs template "
        f"{t['wrong_published_per_1000']:.1f}, llm_only {out['designs']['llm_only']['wrong_published_per_1000']:.1f}; "
        f"auto {p['auto_share']:.0%}; {time.time() - t0:.0f}s",
        file=sys.stderr,
    )
    return out
