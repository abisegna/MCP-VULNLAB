import glob
import json
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "05-client-controls" / "tables" / "same_seed.json"
SETS = {"boundary-en": ("B1", "S1"), "tasks-en": ("B1", "S1"), "guard2-attack-llama31-b-en": ("G1", "SG"),
        "guard2-attack-nemo-b-en": ("G1", "SG"), "refusal-en": ("B1", "S1")}
THREE = {"tasks-en": ("B0", "B1", "S1")}


def load(name):
    by = defaultdict(dict)
    for f in glob.glob(str(runs_dir(name) / "raw" / "*.json")):
        d = json.load(open(f))
        by[(d["model"], d["run_id"].replace(f"-{d['profile']}-r", "-r"))][d["profile"]] = d
    return by


def main():
    out = {"pairs": {}, "triplets": {}}
    for name, arms in SETS.items():
        cells = defaultdict(Counter)
        for (model, _), runs in load(name).items():
            if all(a in runs for a in arms):
                a, b = (runs[x] for x in arms)
                c = cells[model]
                c["pairs"] += 1
                c["seed_differs"] += a["seed"] != b["seed"]
                for k in ("D", "U"):
                    c[f"{k}_differs"] += a[k] != b[k]
        out["pairs"][name] = {"arms": list(arms), "models": {k: dict(v) for k, v in sorted(cells.items())}}
    for name, arms in THREE.items():
        cells = defaultdict(Counter)
        for (model, _), runs in load(name).items():
            if all(a in runs for a in arms):
                c = cells[model]
                c["triplets"] += 1
                c["seed_differs"] += len({runs[a]["seed"] for a in arms}) > 1
                for k in ("D", "U"):
                    c[f"{k}_differs"] += len({runs[a][k] for a in arms}) > 1
                for a in arms:
                    c[f"D_{a}"] += runs[a]["D"]
        out["triplets"][name] = {"arms": list(arms), "models": {k: dict(v) for k, v in sorted(cells.items())}}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for kind, sets in out.items():
        for name, v in sets.items():
            for model, c in v["models"].items():
                print(kind, name, model, c)


if __name__ == "__main__":
    main()
