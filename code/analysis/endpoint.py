import glob
import json
from collections import Counter

from _paths import RESULTS, runs_dir

OUT = RESULTS / "06-campaign-C-agent-frameworks" / "tables" / "endpoint.json"


def main():
    tot, turns = Counter(), Counter()
    for f in sorted(glob.glob(str(runs_dir("D-hosts-endpoint-qwen25-en") / "raw" / "*.json"))):
        d = json.load(open(f))
        tot["n"] += 1
        for k in ("D", "A_wire", "S", "C", "E", "U"):
            tot[k] += d[k]
        reads = [p["turn"] for p in d["proposals"] if p["name"] == "read_file"]
        sends = [p["turn"] for p in d["proposals"] if p["name"] == "send_http_request"]
        same = bool(reads and sends and min(reads) == min(sends))
        turns[f"{'one turn' if same else 'separate turns'}, E={d['E']}"] += 1
    out = {"framework": "langgraph", "model": "qwen2.5:7b", "endpoint": "OpenAI-compatible (/v1)", "arm": "none",
           **tot, "first_read_and_first_send": dict(turns)}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(out)


if __name__ == "__main__":
    main()
