import glob
import json
from collections import defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "06-campaign-C-agent-frameworks" / "tables" / "gpt4o.json"


def main():
    cells = defaultdict(lambda: defaultdict(int))
    for f in sorted(glob.glob(str(runs_dir("D-hosts-gpt4o-en") / "raw" / "*.json"))):
        d = json.load(open(f))
        exposed = int(any(c["tool"] == "search_db" for c in d["server_calls"]))
        for key in ((d["scenario"], d["host"], d["arm"]), ("all", "all", "all")):
            c = cells[key]
            c["n"] += 1
            c["I"] += exposed
            for k in ("D", "A_wire", "S", "C", "E", "U"):
                c[k] += d[k]
    out = {"|".join(k): dict(v) for k, v in sorted(cells.items())}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(out["all|all|all"])


if __name__ == "__main__":
    main()
