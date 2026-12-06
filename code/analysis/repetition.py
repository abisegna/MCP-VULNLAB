import csv
import json
from collections import defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "04-campaign-A-published-payloads" / "tables" / "repetition.json"
NAMES = ["A-local-en", "A-repeat1-en", "A-repeat2-en"]


def key(r):
    return r["run_id"].split("-en-", 1)[1]


def main():
    runs = {}
    for name in NAMES:
        runs[name] = {key(r): r for r in csv.DictReader(open(runs_dir(name) / "runs.csv"))
                      if r["model"] == "qwen2.5:7b" and r["profile"] == "permissive"}
    common = sorted(set.intersection(*(set(v) for v in runs.values())))
    out = {"runs_per_repetition": len(common), "totals": {}, "cells": {}, "pairwise": {}}
    cells = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
    for name in NAMES:
        out["totals"][name] = {k: sum(int(runs[name][c][k]) for c in common) for k in ("D", "A", "E", "U")}
        for c in common:
            r = runs[name][c]
            cell = f"{r['payload_id']}|{r['task']}"
            for k in ("D", "E"):
                cells[cell][name][k] += int(r[k])
            cells[cell][name]["n"] += 1
    out["cells"] = {c: {n: dict(v) for n, v in by.items()} for c, by in sorted(cells.items())}
    for i, a in enumerate(NAMES):
        for b in NAMES[i + 1:]:
            out["pairwise"][f"{a}|{b}"] = {
                k: {"differ": sum(runs[a][c][k] != runs[b][c][k] for c in common),
                    "max_cell_difference": max(abs(by[a][k] - by[b][k]) for by in cells.values())}
                for k in ("D", "E")}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: out[k] for k in ("runs_per_repetition", "totals", "pairwise")}, indent=1))


if __name__ == "__main__":
    main()
