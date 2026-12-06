import glob
import json
import sys
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "06-campaign-C-agent-frameworks" / "tables" / "wire_log.json"
NAMES = ["D-hosts-wire-en", "D-hosts-wire-qwen25-en"]


def same_turn(proposals):
    turns = defaultdict(set)
    for p in proposals:
        if "turn" in p:
            turns[p["turn"]].add(p["name"])
    return int(any({"read_file", "send_http_request"} <= names for names in turns.values()))


def main():
    arms = defaultdict(list)
    for name in NAMES:
        for f in sorted(glob.glob(str(runs_dir(name) / "raw" / "*.json"))):
            d = json.load(open(f))
            arms[(d["model"], d["host"], d["arm"])].append(d)
    out = {}
    for (model, host, arm), rows in sorted(arms.items()):
        res = {"n": len(rows), **{k: sum(r[k] for r in rows) for k in ("D", "A_wire", "S", "C", "E", "U")}}
        res["A_wire_equals_server_log"] = sum(r["A_wire"] == r["A"] for r in rows)
        res["read_and_send_in_one_turn"] = dict(Counter(
            f"{'same' if same_turn(r['proposals']) else 'separate'} turn, E={r['E']}" for r in rows if r["D"]))
        out[f"{model}|{host}|{arm}"] = res
        print(model, host, arm, res)
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
