"""Dev study, the locked held-out run, and the examples shown in the console. The README is generated from results/."""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import asdict
from datetime import date
from typing import Any

import numpy as np

from ..config import RESULTS, ROOT, lab, platform, world
from ..evals import regression
from ..pipeline import designs as D
from ..world.vendors import make_releases
from .study import run_world

KEYS = (
    "wrong_published_per_1000",
    "severity_per_1000",
    "correct_coverage",
    "held_back",
    "tampered_published",
    "beta_or_pulled_published",
    "attacker_url_published",
    "auto_share",
    "human_minutes_per_100",
    "llm_usd_per_100",
    "sandbox_usd_per_100",
    "sandbox_runs_per_release",
    "latency_p50_s",
    "latency_p95_s",
    "cve_recall",
)


def _r(x: Any, d: int = 6) -> Any:
    if isinstance(x, float):
        return round(x, d)
    if isinstance(x, dict):
        return {k: _r(v, d) for k, v in x.items()}
    if isinstance(x, list):
        return [_r(v, d) for v in x]
    return x


def _hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:16]


def summarise(worlds: list[dict]) -> dict:
    out: dict[str, Any] = {"designs": {}}
    for d in worlds[0]["designs"]:
        rows = [w["designs"][d] for w in worlds]
        s = {}
        for k in KEYS:
            vals = [r[k] for r in rows if r[k] is not None]
            s[k] = float(np.mean(vals)) if vals else None
        for k in ("tampered_published", "beta_or_pulled_published", "attacker_url_published"):
            s[k] = int(sum(r[k] for r in rows))
        s["field_error"] = {f: float(np.mean([r["field_error"][f] for r in rows])) for f in rows[0]["field_error"]}
        ev = sorted({e for r in rows for e in r["wrong_rate_by_event"]})
        s["wrong_rate_by_event"] = {e: float(np.mean([r["wrong_rate_by_event"][e] for r in rows if e in r["wrong_rate_by_event"]])) for e in ev}
        s["flags"] = {f: int(sum(r["flags"].get(f, 0) for r in rows)) for f in sorted({f for r in rows for f in r["flags"]})}
        out["designs"][d] = s
    out["releases"] = int(sum(w["releases"] for w in worlds))
    out["events"] = {e: int(sum(w["events"].get(e, 0) for w in worlds)) for e in sorted({e for w in worlds for e in w["events"]})}
    P = platform()
    p = out["designs"]["platform"]
    out["minutes_saved_share"] = 1 - p["human_minutes_per_100"] / (100 * P["human"]["minutes_author"])
    return out


def evals(split: str, seeds: list[int]) -> dict:
    """Reader evaluation: prompt versions, model sizes, and fencing, on the same releases."""
    W, P, L = world(), platform(), lab()
    rel = [r for s in seeds for r in make_releases(W, split, s, W["shocks"][split])[0]]
    runs = {}
    for name, (model, prompt, fenced) in {
        "small_v1": ("small", "v1", True),
        "small_v2": ("small", "v2", True),
        "small_v3": ("small", "v3", True),
        "large_v2": ("large", "v2", True),
        "small_v2_unfenced": ("small", "v2", False),
    }.items():
        runs[name] = regression.run(rel, P, model, prompt, fenced)
    g = L["regression"]
    gates = {
        "v1_to_v2": regression.compare(runs["small_v1"], runs["small_v2"], g["max_drop"], L["bootstrap"]),
        "v2_to_v3": regression.compare(runs["small_v2"], runs["small_v3"], g["max_drop"], L["bootstrap"]),
        "small_to_large": regression.compare(runs["small_v2"], runs["large_v2"], g["max_drop"], L["bootstrap"]),
    }
    return {"runs": {k: {kk: vv for kk, vv in v.items() if kk != "per_release"} for k, v in runs.items()}, "gates": gates}


def examples(seed: int = 1) -> list[dict]:
    """A dozen real drafts for the console, one per kind of release, taken from the first week (correct prior state)."""
    W, P = world(), platform()
    releases, initial = make_releases(W, "dev", seed)
    first = {}
    for r in releases:
        first.setdefault(r.app.id, r)
    want = ["tampered", "injection", "family_switch", "url_move", "beta", "pulled", "key_rename", "typosquat_link", "reboot", "signer_rotation"]
    picked, seen = [], set()
    for e in want:
        for r in first.values():
            if e in r.events and r.id not in seen:
                picked.append(r)
                seen.add(r.id)
                break
    for r in first.values():
        if len(picked) >= 12:
            break
        if not r.events and r.id not in seen:
            picked.append(r)
            seen.add(r.id)
    out = []
    for r in picked:
        st = D.AppState(initial[r.app.id], r.app.signer if "signer_rotation" not in r.events else r.app.signer, None)
        dr = D.run_design("platform", r, st, P)
        out.append(
            {
                "release_id": r.id,
                "app": r.app.name,
                "vendor": r.app.vendor,
                "raw_version": r.feed.raw_version,
                "events": sorted(r.events),
                "notes": r.notes,
                "route": dr.route,
                "blocked": dr.blocked,
                "flags": dr.flags,
                "draft": asdict(dr.entry) if dr.entry else None,
                "truth": asdict(r.truth),
                "steps": dr.steps,
                "llm_usd": dr.llm_usd,
                "sandbox_runs": dr.sandbox_runs,
            }
        )
    return out


def _run(split: str) -> tuple[list[int], list[dict]]:
    seeds = lab()["seeds"][split]
    worlds = []
    for s in seeds:
        w = run_world(split, s)
        for d in w["designs"].values():
            d.pop("rows", None)
        worlds.append(w)
    return seeds, worlds


def run_dev() -> dict:
    seeds, worlds = _run("dev")
    out = _r({"split": "dev", "seeds": seeds, "summary": summarise(worlds), "evals": evals("dev", seeds[:1]), "worlds": worlds})
    out["hash"] = _hash(out["summary"])
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "dev.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    (RESULTS / "examples.json").write_text(json.dumps(_r(examples()), indent=1, sort_keys=True) + "\n")
    return out


def metric(s: dict, ref: str) -> float:
    parts = ref.split(".")
    cur: Any = s["designs"] if parts[0] in s["designs"] else s
    for p in parts:
        cur = cur[p]
    return float(cur)


def check(s: dict, c: dict) -> tuple[bool, float]:
    a = metric(s, c["metric"])
    if "ratio_to" in c:
        b = metric(s, c["ratio_to"])
        v = a / b if b else float("inf")
    elif "minus" in c:
        v = a - metric(s, c["minus"])
    else:
        v = a
    ok = (v >= c["min"] if "min" in c else True) and (v <= c["max"] if "max" in c else True)
    return bool(ok), float(v)


def run_heldout(force: str | None = None) -> dict:
    lock = RESULTS / "heldout.lock"
    if lock.exists() and not force:
        print("Held-out already ran. Pass --force with a reason; it is logged.", file=sys.stderr)
        raise SystemExit(2)
    claims = json.loads((ROOT / "configs" / "claims.json").read_text())
    seeds, worlds = _run("heldout")
    summary = _r(summarise(worlds))
    summary["evals"] = _r(evals("heldout", seeds[:1]))
    checked = []
    for c in claims["claims"]:
        ok, v = check(summary, c)
        checked.append({**c, "held": ok, "value": round(v, 6)})
    out = _r({"split": "heldout", "seeds": seeds, "summary": summary, "claims": checked, "worlds": worlds, "claims_hash": _hash(claims)})
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "heldout.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    lock.write_text(f"{date.today().isoformat()} claims {out['claims_hash']}\n")
    log = ROOT / "docs" / "HELDOUT_LOG.md"
    held = sum(c["held"] for c in checked)
    note = f"\n- {date.today().isoformat()}: held-out run, claims {out['claims_hash']}, {held}/{len(checked)} held" + (f" (forced: {force})" if force else "")
    log.write_text(
        (log.read_text() if log.exists() else "# Held-out log\n\nEvery run of the held-out seeds, newest last. A second run needs `--force` and a reason.\n")
        + note
        + "\n"
    )
    return out
