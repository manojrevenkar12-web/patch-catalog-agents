"""pca dev | heldout [--force REASON] | readme | eval --baseline v2 --candidate v3 | serve"""

from __future__ import annotations

import argparse
import json
import sys


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pca")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("dev", help="run every design on the dev quarters")
    h = sub.add_parser("heldout", help="run the held-out quarters once, against configs/claims.json")
    h.add_argument("--force", default=None)
    sub.add_parser("readme", help="regenerate README.md and the console data from results/")
    e = sub.add_parser("eval", help="regression gate for a prompt or model change on the dev releases")
    e.add_argument("--baseline", default="v2")
    e.add_argument("--candidate", default="v3")
    e.add_argument("--model", default="small")
    e.add_argument("--candidate-model", default=None)
    a = ap.parse_args(argv)
    if a.cmd == "dev":
        from .lab.run import run_dev

        print(f"dev hash {run_dev()['hash']}")
    elif a.cmd == "heldout":
        from .lab.run import run_heldout

        out = run_heldout(a.force)
        print(f"{sum(c['held'] for c in out['claims'])}/{len(out['claims'])} claims held")
    elif a.cmd == "readme":
        from .lab.report import render

        render()
    elif a.cmd == "eval":
        from .config import lab, platform, world
        from .evals import regression
        from .world.vendors import make_releases

        W, P, L = world(), platform(), lab()
        rel = make_releases(W, "dev", L["seeds"]["dev"][0])[0]
        base = regression.run(rel, P, a.model, a.baseline)
        cand = regression.run(rel, P, a.candidate_model or a.model, a.candidate)
        res = regression.compare(base, cand, L["regression"]["max_drop"], L["bootstrap"])
        for f, v in res["fields"].items():
            mark = "REGRESSED" if v["regressed"] else ("improved" if v["improved"] else "")
            print(f"{f:18s} {v['baseline']:.3f} -> {v['candidate']:.3f}  [{v['lo']:+.3f}, {v['hi']:+.3f}] {mark}")
        print(json.dumps({"pass": res["pass"], "usd_per_1000": [round(base["usd_per_1000"], 3), round(cand["usd_per_1000"], 3)]}))
        return 0 if res["pass"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
