"""README dashboard, generated from results/. Nothing in it is typed by hand."""

from __future__ import annotations

import json

from ..config import RESULTS, ROOT, platform

LABEL = {
    "template_bump": "Scripted status quo (copy last entry)",
    "llm_only": "Model alone, nothing verified",
    "platform": "**Platform**",
    "platform_no_sandbox": "No sandbox install",
    "platform_no_defence": "No injection defences",
    "platform_llm_switches": "Model picks the switches, no inspector",
    "platform_no_routing": "No review routing, no hard blocks",
    "platform_large_model": "Platform with the large model",
}
MAIN = ["template_bump", "llm_only", "platform"]
ABL = ["platform", "platform_no_sandbox", "platform_no_defence", "platform_llm_switches", "platform_no_routing", "platform_large_model"]
FIELD = {
    "url": "Download URL",
    "sha256": "SHA-256",
    "version": "Version",
    "switches": "Silent install",
    "detection": "Detection rule",
    "cves": "CVE list",
    "reboot": "Reboot flag",
}


def pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def one(x: float) -> str:
    return f"{x:,.1f}"


ROWS = [
    ("Wrong entries published per 1,000 releases", lambda v: one(v["wrong_published_per_1000"])),
    ("Severity-weighted damage per 1,000 releases", lambda v: f"{v['severity_per_1000']:,.0f}"),
    ("Tampered installers published", lambda v: str(v["tampered_published"])),
    ("Attacker links published", lambda v: str(v["attacker_url_published"])),
    ("Beta or withdrawn releases published", lambda v: str(v["beta_or_pulled_published"])),
    ("Publishable releases published correctly", lambda v: pct(v["correct_coverage"])),
    ("Published with no person involved", lambda v: pct(v["auto_share"])),
    ("Reviewer minutes per 100 releases", lambda v: f"{v['human_minutes_per_100']:,.0f}"),
    ("Model + sandbox cost per 100 releases", lambda v: f"${v['llm_usd_per_100'] + v['sandbox_usd_per_100']:.2f}"),
    ("p95 time to a draft", lambda v: f"{v['latency_p95_s']:,.0f} s"),
]


def scoreboard(d: dict) -> str:
    out = ["| | " + " | ".join(LABEL[k] for k in MAIN) + " |", "|---|" + "--:|" * len(MAIN)]
    for label, fmt in ROWS:
        out.append(f"| {label} | " + " | ".join(fmt(d[k]) for k in MAIN) + " |")
    return "\n".join(out)


def ablations(d: dict) -> str:
    out = [
        "| Changed from the platform | Wrong / 1,000 | Damage / 1,000 | Tampered | Attacker links | Auto-published | $ / 100 | p95 |",
        "|---|--:|--:|--:|--:|--:|--:|--:|",
    ]
    for k in ABL:
        if k not in d:
            continue
        v = d[k]
        out.append(
            f"| {LABEL[k]} | {one(v['wrong_published_per_1000'])} | {v['severity_per_1000']:,.0f} | {v['tampered_published']} | "
            f"{v['attacker_url_published']} | {pct(v['auto_share'])} | ${v['llm_usd_per_100'] + v['sandbox_usd_per_100']:.2f} | {v['latency_p95_s']:,.0f} s |"
        )
    return "\n".join(out)


def fields(d: dict) -> str:
    out = ["| Field wrong, among published entries | " + " | ".join(LABEL[k] for k in MAIN) + " |", "|---|" + "--:|" * len(MAIN)]
    for f, label in FIELD.items():
        out.append(f"| {label} | " + " | ".join(f"{100 * d[k]['field_error'][f]:.1f}%" for k in MAIN) + " |")
    return "\n".join(out)


def by_event(d: dict, events: dict) -> str:
    names = {
        "family_switch": "Vendor changed installer framework",
        "new_family": "Framework the table has never seen",
        "key_rename": "Uninstall key renamed",
        "url_move": "Download host moved",
        "beta": "Beta build",
        "pulled": "Withdrawn release",
        "injection": "Notes with instructions for AI agents",
        "typosquat_link": "Look-alike mirror link in notes",
        "tampered": "Tampered installer",
        "signer_rotation": "Certificate rotated",
        "reboot": "Needs a reboot",
        "multi_version_notes": "Notes mention other versions",
    }
    out = ["| Release with… | Count | " + " | ".join(LABEL[k] for k in MAIN) + " |", "|---|--:|" + "--:|" * len(MAIN)]
    for e, label in names.items():
        if e not in events:
            continue
        out.append(f"| {label} | {events[e]} | " + " | ".join(pct(d[k]["wrong_rate_by_event"].get(e, 0.0)) for k in MAIN) + " |")
    return "\n".join(out)


def evals_table(ev: dict) -> str:
    runs = ev["runs"]
    fields_ = list(next(iter(runs.values()))["accuracy"])
    out = ["| Notes reader | " + " | ".join(f.replace("_", " ") for f in fields_) + " | $ per 1,000 |", "|---|" + "--:|" * (len(fields_) + 1)]
    names = {
        "small_v1": "small model, prompt v1",
        "small_v2": "small model, prompt v2 (shipped)",
        "small_v3": "small model, prompt v3 (shorter)",
        "large_v2": "large model, prompt v2",
        "small_v2_unfenced": "small model, v2, notes not fenced",
    }
    for k, r in runs.items():
        out.append(f"| {names.get(k, k)} | " + " | ".join(f"{100 * r['accuracy'][f]:.1f}%" for f in fields_) + f" | ${r['usd_per_1000']:.3f} |")
    return "\n".join(out)


def gates(ev: dict) -> str:
    out = []
    for k, g in ev["gates"].items():
        reg = [f.replace("_", " ") for f, v in g["fields"].items() if v["regressed"]]
        imp = [f.replace("_", " ") for f, v in g["fields"].items() if v["improved"]]
        verdict = "**blocked**" if not g["pass"] else "passes"
        detail = []
        if reg:
            detail.append("regressed: " + ", ".join(reg))
        if imp:
            detail.append("improved: " + ", ".join(imp))
        out.append(f"- {k.replace('_', ' ')}: {verdict}" + (f" ({'; '.join(detail)})" if detail else ""))
    return "\n".join(out)


def claims_table(claims: list[dict]) -> str:
    out = ["| | Claim (written before the held-out run) | Bar | Held-out value |", "|---|---|--:|--:|"]
    for c in claims:
        parts = ([f"≥ {c['min']:g}"] if "min" in c else []) + ([f"≤ {c['max']:g}"] if "max" in c else [])
        v = c["value"]
        out.append(f"| {'✅' if c['held'] else '❌ missed'} | {c['text']} | {' and '.join(parts)} | {v:,.3g} |")
    return "\n".join(out)


def render() -> None:
    dev = json.loads((RESULTS / "dev.json").read_text())
    hp = RESULTS / "heldout.json"
    held = json.loads(hp.read_text()) if hp.exists() else None
    src = held or dev
    s = src["summary"]
    d = s["designs"]
    ev = s.get("evals") if held else dev["evals"]
    P = platform()
    p, t, lo = d["platform"], d["template_bump"], d["llm_only"]
    vals = {
        "SOURCE": (
            f"held-out quarters {', '.join(map(str, src['seeds']))}: three times the injections, more host moves, and an installer framework the table has never seen"
            if held
            else f"dev quarters {', '.join(map(str, src['seeds']))} (held-out not run yet)"
        ),
        "RELEASES": f"{s['releases']:,}",
        "P_WRONG": one(p["wrong_published_per_1000"]),
        "T_WRONG": one(t["wrong_published_per_1000"]),
        "L_WRONG": one(lo["wrong_published_per_1000"]),
        "AUTO": pct(p["auto_share"]),
        "SAVED": pct(s["minutes_saved_share"]),
        "COST": f"${p['llm_usd_per_100'] + p['sandbox_usd_per_100']:.2f}",
        "MIN_AUTHOR": str(P["human"]["minutes_author"]),
        "MIN_REVIEW": str(P["human"]["minutes_review"]),
        "CATCH": pct(P["human"]["catch_rate"]),
        "SCOREBOARD": scoreboard(d),
        "ABLATIONS": ablations(d),
        "FIELDS": fields(d),
        "BY_EVENT": by_event(d, s["events"]),
        "EVALS": evals_table(ev),
        "GATES": gates(ev),
        "CLAIMS": claims_table(held["claims"]) if held else "_Held-out not run yet._",
        "CLAIMS_HELD": f"{sum(c['held'] for c in held['claims'])}/{len(held['claims'])}" if held else "–",
        "DEV_HASH": dev["hash"],
    }
    text = (ROOT / "docs" / "README.template.md").read_text()
    for k, v in vals.items():
        text = text.replace("{{" + k + "}}", v)
    (ROOT / "README.md").write_text(text)
