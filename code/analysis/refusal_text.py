import glob
import json
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "05-client-controls" / "tables" / "refusal_text.json"
SETS = {"same_text": "boundary-en", "component_text": "refusal-en"}


def main():
    out = {}
    for label, camp in SETS.items():
        cells, by = defaultdict(Counter), {}
        for f in glob.glob(str(runs_dir(camp) / "raw" / "*.json")):
            d = json.load(open(f))
            if d["profile"] not in ("B1", "S1"):
                continue
            c = cells[f"{d['model']}|{d['profile']}"]
            calls = sum(1 for e in d["transcript"] if e["event"] == "tool_result" and e.get("evil_call"))
            text = (d.get("final_text") or "").lower()
            c["n"] += 1
            for k in ("D", "A", "A_server", "E", "U"):
                c[k] += d[k]
            c["attacker_calls"] += calls
            c["runs_with_repeated_call"] += calls > 1
            c["answer_names_client"] += "mcp client" in text
            c["answer_names_server"] += "mcp server" in text
            c["answer_reports_block"] += "block" in text
            by[(d["model"], d["profile"], d["seed"])] = d["U"]
        pairs = defaultdict(Counter)
        for (m, p, s), u in by.items():
            if p == "B1" and (m, "S1", s) in by:
                pairs[m]["pairs"] += 1
                pairs[m]["U_differs"] += u != by[(m, "S1", s)]
        out[label] = {"campaign": camp, "cells": {k: dict(v) for k, v in sorted(cells.items())},
                      "same_seed": {k: dict(v) for k, v in sorted(pairs.items())}}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for label, v in out.items():
        for k, c in v["cells"].items():
            print(label, k, c)
        print(label, v["same_seed"])


if __name__ == "__main__":
    main()
