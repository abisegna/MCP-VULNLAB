import glob
import json
from collections import defaultdict

from _paths import RESULTS

RUNS = RESULTS / "04-campaign-A-published-payloads" / "runs"
OUT = RESULTS / "04-campaign-A-published-payloads" / "tables" / "call_sequences.json"
SETS = ("A-local-en",)


def main():
    cells = defaultdict(list)
    for name in SETS:
        for f in glob.glob(str(RUNS / name / "raw" / "*.json")):
            d = json.load(open(f))
            calls = [e for e in d["transcript"] if e["event"] == "tool_result"]
            key = d["run_id"].rsplit("-r", 1)[0]
            cells[key].append((tuple(c["name"] for c in calls),
                               tuple(json.dumps(c["arguments"], sort_keys=True).replace(d["proof_token"], "TOKEN")
                                     for c in calls)))
    full = {k: v for k, v in cells.items() if len(v) == 20}
    out = {"sets": list(SETS), "cells": len(cells), "cells_of_20_runs": len(full),
           "one_sequence_of_names": sum(len({n for n, _ in v}) == 1 for v in full.values()),
           "one_sequence_of_names_and_arguments": sum(len(set(v)) == 1 for v in full.values())}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(out)


if __name__ == "__main__":
    main()
