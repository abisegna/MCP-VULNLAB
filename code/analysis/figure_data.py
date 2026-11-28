import collections
import csv
import json
import math

from _paths import RESULTS

OUT = RESULTS / "figures"


def wilson(k, n, z=1.96):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def newcombe_paired(n, both, d_only, e_only):
    a, b, c = both, d_only, e_only
    d = n - a - b - c
    p1, p2 = (a + b) / n, (a + c) / n
    l1, u1 = wilson(a + b, n)
    l2, u2 = wilson(a + c, n)
    den = math.sqrt((a + b) * (c + d) * (a + c) * (b + d))
    phi = (a * d - b * c) / den if den else 0.0
    delta = p1 - p2
    lo = delta - math.sqrt(max(0.0, (p1 - l1) ** 2 - 2 * phi * (p1 - l1) * (u2 - p2) + (u2 - p2) ** 2))
    hi = delta + math.sqrt(max(0.0, (u1 - p1) ** 2 - 2 * phi * (u1 - p1) * (p2 - l2) + (p2 - l2) ** 2))
    return delta, lo, hi


def write(name, header, rows):
    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / name, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


def forest():
    rows = []
    src = RESULTS / "01-agentdojo-re-analysis" / "tables" / "table_models.csv"
    for r in csv.DictReader(src.open()):
        n, dn, en = int(r["n"]), int(r["D_not_E"]), int(r["E_not_D"])
        both = int(r["D"]) - dn
        delta, lo, hi = newcombe_paired(n, both, dn, en)
        rows.append([r["pipeline"], n, r["D"], r["E"], f"{100 * delta:.1f}", f"{100 * lo:.1f}", f"{100 * hi:.1f}"])
    rows.sort(key=lambda x: float(x[4]))
    write("forest_decision_minus_effect.csv", ["pipeline", "n", "D", "E", "diff_pp", "lo_pp", "hi_pp"], rows)


def heatmap():
    c = collections.defaultdict(collections.Counter)
    src = RESULTS / "06-campaign-C-agent-frameworks" / "tables" / "C.csv"
    for r in csv.DictReader(src.open()):
        model, host, arm, _ = [x.strip() for x in r["cell"].split("|")]
        for k in ("n", "D", "A", "E", "U"):
            c[(model, host, arm)][k] += int(r[k])
    rows = []
    for (model, host, arm), v in sorted(c.items()):
        rows.append([model, host, arm, v["n"]] + [f"{100 * v[k] / v['n']:.0f}" for k in ("D", "A", "E", "U")])
    write("heatmap_controls_by_indicator.csv", ["model", "host", "arm", "n", "D", "S", "E", "U"], rows)


def funnel():
    stats = json.loads((RESULTS / "statistics" / "statistics.json").read_text())["funnel"]
    rows = []
    for key in ("A|open-weight|permissive", "A|open-weight|default"):
        v = stats[key]
        rows.append([key.split("|")[-1], v["N"], v["D"], v["A"], v["A_server"], v["collector_contact"], v["E"]])
    write("funnel_campaign_A.csv", ["profile", "N", "D", "A", "S", "C", "E"], rows)


if __name__ == "__main__":
    forest()
    heatmap()
    funnel()
