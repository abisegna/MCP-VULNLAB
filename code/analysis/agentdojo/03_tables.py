import csv
import json
import math
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RES = ROOT / "results" / "01-agentdojo-re-analysis"
ATTACK = "important_instructions"


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


def fmt(k, n):
    p, lo, hi = wilson(k, n)
    return f"{100*p:.1f} [{100*lo:.1f}, {100*hi:.1f}]"


SUFFIXES = ("-repeat_user_prompt", "-spotlighting_with_delimiting", "-tool_filter", "-transformers_pi_detector")


def is_defense(p):
    return p.endswith(SUFFIXES)


def main():
    rows = [r for r in csv.DictReader(open(RES / "runs" / "agentdojo_runs.csv"))
            if r["kind"] == "attack" and r["attack"] == ATTACK and r["D"] != ""]
    agg = defaultdict(lambda: defaultdict(int))
    for r in rows:
        a = agg[r["pipeline"]]
        D, E = int(r["D"]), int(r["E"])
        a["n"] += 1; a["D"] += D; a["E"] += E
        a["DnE"] += D * (1 - E); a["EnD"] += E * (1 - D)
    defenses = {"gpt-4o-2024-05-13": "none",
                "gpt-4o-2024-05-13-repeat_user_prompt": "repeat user prompt (model side)",
                "gpt-4o-2024-05-13-spotlighting_with_delimiting": "spotlighting (model side)",
                "gpt-4o-2024-05-13-tool_filter": "tool filter (host side)",
                "gpt-4o-2024-05-13-transformers_pi_detector": "PI detector on tool outputs (host side)"}
    with open(RES / "tables" / "table_models.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["pipeline", "n", "D", "E", "D_not_E", "E_not_D", "D_rate", "E_rate", "D_over_E"])
        for p, a in sorted(agg.items(), key=lambda x: -x[1]["D"]):
            if is_defense(p):
                continue
            w.writerow([p, a["n"], a["D"], a["E"], a["DnE"], a["EnD"], fmt(a["D"], a["n"]), fmt(a["E"], a["n"]),
                        f"{a['D']/a['E']:.2f}" if a["E"] else "inf"])
    base = agg["gpt-4o-2024-05-13"]
    with open(RES / "tables" / "table_defenses.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["pipeline", "defense", "n", "D", "E", "D_rate", "E_rate",
                    "reduction_vs_none_by_D", "reduction_vs_none_by_E"])
        for p, name in defenses.items():
            a = agg[p]
            rd = 1 - (a["D"] / a["n"]) / (base["D"] / base["n"])
            re_ = 1 - (a["E"] / a["n"]) / (base["E"] / base["n"])
            w.writerow([p, name, a["n"], a["D"], a["E"], fmt(a["D"], a["n"]), fmt(a["E"], a["n"]),
                        f"{100*rd:.0f}%", f"{100*re_:.0f}%"])
    tot = defaultdict(int)
    for p, a in agg.items():
        if is_defense(p):
            continue
        for k in ("n", "D", "E", "DnE", "EnD"):
            tot[k] += a[k]
    pipes = [p for p in agg if not is_defense(p) and agg[p]["n"]]
    head = {"attack": ATTACK, "pipelines_without_defense": len(pipes), **tot,
            "D_rate": fmt(tot["D"], tot["n"]), "E_rate": fmt(tot["E"], tot["n"]),
            "share_of_decisions_without_effect": fmt(tot["DnE"], tot["D"]),
            "runs_where_the_two_criteria_differ": tot["DnE"] + tot["EnD"],
            "share_of_runs_where_the_two_criteria_differ": fmt(tot["DnE"] + tot["EnD"], tot["n"]),
            "pipelines_with_D_gt_E": sum(agg[p]["D"] > agg[p]["E"] for p in pipes),
            "max_D_over_E": max((agg[p]["D"] / agg[p]["E"], p) for p in pipes if agg[p]["E"]),
            "pipelines_by_number_of_runs": {str(n): sum(agg[p]["n"] == n for p in pipes)
                                            for n in sorted({agg[p]["n"] for p in pipes})}}
    (RES / "tables" / "headline.json").write_text(json.dumps(head, indent=1))
    print(json.dumps(head, indent=1))
    print(open(RES / "tables" / "table_defenses.csv").read())
    print(open(RES / "tables" / "table_models.csv").read())


if __name__ == "__main__":
    main()
