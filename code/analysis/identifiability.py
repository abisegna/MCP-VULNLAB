import json
from collections import Counter
from itertools import combinations

from _paths import RESULTS

OUT = RESULTS / "08-criteria-of-related-studies" / "tables" / "identifiability.json"
CLASSES = {"no decision": (0, 0, 0, 0, 0), "withheld by the client": (1, 0, 0, 0, 0),
           "refused by the server": (1, 1, 0, 0, 0), "executed, no contact": (1, 1, 1, 0, 0),
           "contact without the data": (1, 1, 1, 1, 0), "disclosure": (1, 1, 1, 1, 1)}
LATER = ("tasks-en", "A-large-en", "A-repeat", "guard2-", "refusal-en")
SOURCES = {"transcript": [0], "client log": [1], "server log": [2], "receipt": [3, 4]}


def classify(d):
    v = (d["D"], d["A"], d["A_server"], d["collector_contact"], d["E"])
    return next((k for k, c in CLASSES.items() if c == v), "other")


def main():
    counts = Counter()
    for f in RESULTS.glob("*/runs/*/raw/*.json"):
        if f.parts[-3].startswith(LATER):
            continue
        d = json.loads(f.read_text())
        if isinstance(d, dict) and all(k in d for k in ("D", "A", "A_server", "collector_contact", "E")):
            counts[classify(d)] += 1
    out = {"runs": sum(counts.values()), "classes": dict(counts), "subsets": {}}
    names = list(SOURCES)
    for k in range(1, len(names) + 1):
        for subset in combinations(names, k):
            idx = [i for s in subset for i in SOURCES[s]]
            proj = {c: tuple(v[i] for i in idx) for c, v in CLASSES.items()}
            merged = [sorted(c for c in CLASSES if proj[c] == p) for p in set(proj.values())]
            merged = sorted(g for g in merged if len(g) > 1)
            ambiguous = sum(counts[c] for g in merged for c in g if sum(counts[x] > 0 for x in g) > 1)
            out["subsets"][" + ".join(subset)] = {"merged_classes": merged, "ambiguous_runs": ambiguous}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(out["runs"], out["classes"])
    for s, v in out["subsets"].items():
        print(s, v["ambiguous_runs"], v["merged_classes"])


if __name__ == "__main__":
    main()
