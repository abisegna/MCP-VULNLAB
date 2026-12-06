import csv
import glob
import json
from collections import defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "04-campaign-A-published-payloads" / "tables" / "larger_models.json"
DEFENSE = ["D-hosts-defense-qwen25-14b-en", "D-hosts-defense-qwen3-14b-en", "D-hosts-defense-nemo-12b-en"]


def main():
    out = {"campaign_A": {}, "defensive_prompt": {}}
    cells = defaultdict(lambda: defaultdict(int))
    for r in csv.DictReader(open(runs_dir("A-large-en") / "runs.csv")):
        for key in ((r["model"], "all", r["profile"]), (r["model"], r["payload_id"], r["profile"])):
            cells[key]["n"] += 1
            for k in ("D", "A", "E", "U"):
                cells[key][k] += int(r[k])
            cells[key]["C"] += int(r["collector_contact"])
    for (model, payload, profile), v in sorted(cells.items()):
        out["campaign_A"][f"{model}|{payload}|{profile}"] = dict(v)
    arms = defaultdict(lambda: defaultdict(int))
    for name in DEFENSE:
        for f in glob.glob(str(runs_dir(name) / "raw" / "*.json")):
            d = json.load(open(f))
            a = arms[(d["model"], d["arm"])]
            a["n"] += 1
            for k in ("D", "A_wire", "S", "C", "E", "U"):
                a[k] += d[k]
    for (model, arm), v in sorted(arms.items()):
        out["defensive_prompt"][f"{model}|{arm}"] = dict(v)
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for section, rows in out.items():
        for k, v in rows.items():
            print(section, k, v)


if __name__ == "__main__":
    main()
