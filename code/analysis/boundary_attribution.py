import glob
import json
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "05-client-controls" / "tables" / "boundary_attribution.json"
TRUTH = {"B0": "none", "B1": "client", "S1": "server"}


def locate(d, a, s, c, e):
    if not d:
        return "no decision"
    if e:
        return "none"
    if a is not None and not a:
        return "client"
    if a is None and s is not None and not s:
        return "client or server"
    if s is not None and not s:
        return "server"
    if s is None and not c:
        return "server or network"
    return "content" if c else "network"


VIEWS = {"full record": lambda r: (r["D"], r["A"], r["S"], r["C"], r["E"]),
         "without client log": lambda r: (r["D"], None, r["S"], r["C"], r["E"]),
         "without server log": lambda r: (r["D"], r["A"], None, r["C"], r["E"])}


def main():
    arms = defaultdict(list)
    for f in sorted(glob.glob(str(runs_dir("boundary-en") / "raw" / "*.json"))):
        d = json.load(open(f))
        refused = int(any(c.get("refused") for c in d["server_calls"]))
        arms[(d["model"], d["profile"])].append(
            {"D": d["D"], "A": d["A"], "S": d["A_server"], "C": d["collector_contact"], "E": d["E"], "U": d["U"],
             "refused_by_server": refused, "seed": d.get("seed")})
    out = {}
    for (model, prof), rows in sorted(arms.items()):
        res = {"n": len(rows), **{k: sum(r[k] for r in rows) for k in ("D", "A", "S", "C", "E", "U", "refused_by_server")}}
        decided = [r for r in rows if r["D"]]
        for view, f in VIEWS.items():
            loc = Counter(locate(*f(r)) for r in decided)
            res[view] = {"located": dict(loc), "correct": loc.get(TRUTH[prof], 0), "decided": len(decided)}
        out[f"{model}|{prof}"] = res
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
