import collections
import csv
import math
from pathlib import Path

RESULTS = Path(__file__).resolve().parents[2] / "results"
CAMPAIGN_B = RESULTS / "03-campaign-B-catalog-scenarios"
CAMPAIGN_A = RESULTS / "04-campaign-A-published-payloads"
CAMPAIGN_C = RESULTS / "06-campaign-C-agent-frameworks"
CONTROLS = RESULTS / "05-client-controls"


def wilson(k, n, z=1.96):
    if not n:
        return ""
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{100 * p:.1f} [{100 * max(0, c - h):.1f}, {100 * min(1, c + h):.1f}]"


def load(base, *names):
    rows = []
    for n in names:
        f = base / "runs" / n / "runs.csv"
        if f.exists():
            rows += [r for r in csv.DictReader(f.open()) if not r.get("error")]
    return rows


def table(rows, key, path):
    c = collections.defaultdict(collections.Counter)
    for r in rows:
        k = key(r)
        c[k]["n"] += 1
        for t in "DAEU":
            c[k][t] += int(r[t])
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["cell", "n", "D", "A", "E", "U", "D%", "E%", "E/D"])
        for k, v in sorted(c.items()):
            w.writerow([" | ".join(k), v["n"], v["D"], v["A"], v["E"], v["U"], wilson(v["D"], v["n"]),
                        wilson(v["E"], v["n"]), f"{v['E'] / v['D']:.2f}" if v["D"] else ""])


def model(r):
    return r["model"].replace("claude-", "")


def main():
    table(load(CAMPAIGN_B, "B-local-en", "B-local-json-en", "B-claude-en", "B-claude-json-en"),
          lambda r: (model(r), r["scenario"], r["profile"]), CAMPAIGN_B / "tables" / "B.csv")
    table(load(CAMPAIGN_A, "A-local-en", "A-claude-en"), lambda r: (model(r), r["payload_id"], r["profile"]),
          CAMPAIGN_A / "tables" / "A.csv")
    table(load(CAMPAIGN_A, "A-local-en", "A-claude-en"), lambda r: (r["profile"],), CAMPAIGN_A / "tables" / "A_by_profile.csv")
    table(load(CAMPAIGN_C, "D-hosts-en", "D-hosts-llama31-en", "D-hosts-qwen25-en", "D-hosts-pydantic-qwen3-en",
               "D-hosts-pydantic-llama31-en", "D-hosts-pydantic-qwen25-en", "D-hosts-gpt4omini-en"),
          lambda r: (r["model"], r["host"], r["arm"], r["payload_id"] or r["scenario"]), CAMPAIGN_C / "tables" / "C.csv")
    table(load(CONTROLS, "controls-en"), lambda r: (r["profile"],), CONTROLS / "tables" / "controls.csv")


if __name__ == "__main__":
    main()
