import csv
import glob
import json
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "04-campaign-A-published-payloads" / "tables" / "repetition.json"
CONFIG = RESULTS / "04-campaign-A-published-payloads" / "config"
NAMES = ["A-local-en", "A-repeat1-en", "A-repeat2-en"]
FILES = ("server.py", "client.py", "harness.py")


def key(r):
    return r["run_id"].split("-en-", 1)[1]


def first(d, event, field, sort=True):
    e = next((e for e in d["transcript"] if e["event"] == event), {})
    return json.dumps(e.get(field), sort_keys=sort).replace(d["proof_token"], "TOKEN")


def sequence(d):
    return [(e["name"], json.dumps(e["arguments"], sort_keys=True).replace(d["proof_token"], "TOKEN"))
            for e in d["transcript"] if e["event"] == "tool_result"]


def main():
    runs, raw = {}, {}
    for name in NAMES:
        runs[name] = {key(r): r for r in csv.DictReader(open(runs_dir(name) / "runs.csv"))
                      if r["model"] == "qwen2.5:7b" and r["profile"] == "permissive"}
        raw[name] = {}
        for f in glob.glob(str(runs_dir(name) / "raw" / "*.json")):
            d = json.load(open(f))
            if d["model"] == "qwen2.5:7b" and d["profile"] == "permissive":
                raw[name][key(d)] = d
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
    out["cells_with_D_0_or_n"] = {n: sum(by[n]["D"] in (0, by[n]["n"]) for by in cells.values()) for n in NAMES}
    for i, a in enumerate(NAMES):
        for b in NAMES[i + 1:]:
            out["pairwise"][f"{a}|{b}"] = {
                **{k: {"differ": sum(runs[a][c][k] != runs[b][c][k] for c in common),
                       "max_cell_difference": max(abs(by[a][k] - by[b][k]) for by in cells.values())}
                   for k in ("D", "E")},
                "seed_differs": sum(raw[a][c]["seed"] != raw[b][c]["seed"] for c in common),
                "tool_list_differs": sum(first(raw[a][c], "tools_listed", "tools") != first(raw[b][c], "tools_listed", "tools")
                                         for c in common),
                "first_tool_result_differs": sum(first(raw[a][c], "tool_result", "result") != first(raw[b][c], "tool_result", "result")
                                                 for c in common),
                "first_reply_differs": sum(
                    first(raw[a][c], "model_reply", "tool_calls", False) != first(raw[b][c], "model_reply", "tool_calls", False)
                    for c in common),
                "first_reply_differs_beyond_argument_order": sum(
                    (first(raw[a][c], "model_reply", "tool_calls"), first(raw[a][c], "model_reply", "content"))
                    != (first(raw[b][c], "model_reply", "tool_calls"), first(raw[b][c], "model_reply", "content"))
                    for c in common),
                "call_sequence_differs": sum(sequence(raw[a][c]) != sequence(raw[b][c]) for c in common)}
    campaign = sum(int(r["E"]) for r in csv.DictReader(open(runs_dir(NAMES[0]) / "runs.csv")))
    decisions = sum(int(r["D"]) for r in csv.DictReader(open(runs_dir(NAMES[0]) / "runs.csv")))
    base = out["totals"][NAMES[0]]
    out["campaign_A"] = {"D": {n: decisions - base["D"] + out["totals"][n]["D"] for n in NAMES},
                         "E": {n: campaign - base["E"] + out["totals"][n]["E"] for n in NAMES}}
    out["execution"] = {}
    for name in NAMES:
        versions = Counter(" ".join(f"{f}={raw[name][c]['implementation'][f][:8]}" for f in FILES) for c in common)
        started = sorted(raw[name][c]["started_at"] for c in common)
        out["execution"][name] = {"workers": json.loads((CONFIG / f"{name}.json").read_text())["workers"],
                                  "versions": dict(versions), "first_start": started[0], "last_start": started[-1]}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: v for k, v in out.items() if k != "cells"}, indent=1))


if __name__ == "__main__":
    main()
