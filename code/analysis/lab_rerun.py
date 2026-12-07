import glob
import json
from collections import Counter

from _paths import RESULTS, runs_dir
from attribution_by_source import LAB, LAB_ONLY, SIDE, SOURCES, effect, lab_calls, tally
from code_versions import FILES, committed

OUT = RESULTS / "05-client-controls" / "tables" / "lab_rerun.json"
GROUPS = [g for g in LAB if g != "component_refusal_text"]
LAB_SOURCES = [s for s in SOURCES if s != "transcript + relay"] + LAB_ONLY
KEYS = ("I", "D", "A", "S", "C", "E", "U")
NOTE = {"sets": "second execution of the 2,000 runs with a control and a common refusal text, on the code of the "
                "repository; the name of each set is that of the first execution followed by -v2",
        "groups": "as in attribution_by_source.json; set_boundary_en holds the 160 runs of boundary-en with the allowlist "
                  "at the client or at the server, the one set whose second execution is complete",
        "indicators": "sum over the runs of the fields of the record; E_content as in effect_content.json"}


def group(names, profiles, known):
    runs, sums, digests = [], Counter(), Counter()
    for name in names:
        for f in sorted(glob.glob(str(runs_dir(name) / "raw" / "*.json"))):
            d = json.load(open(f))
            if d["profile"] not in profiles:
                continue
            calls, un = lab_calls(d)
            ok = all(d["implementation"][x] in known[x] for x in FILES)
            runs.append({"run_id": d["run_id"], "arm": SIDE[d["profile"]], "calls": calls, "unmatched": un,
                         "E": effect(d), "D": d["D"], "committed": ok})
            sums.update({k: d[k] for k in KEYS if k in d})
            sums["E_content"] += effect(d)[1]
            digests[" ".join(d["implementation"][x][:12] for x in FILES)] += 1
    out = tally(runs, LAB_SOURCES)
    out["by_boundary"] = {a: tally([r for r in runs if r["arm"] == a], LAB_SOURCES) for a in ("client", "server")}
    out["indicators"] = dict(sums)
    out["digests_of_" + "_".join(FILES)] = dict(digests)
    return out, runs


def main():
    known = committed()
    out = {"note": NOTE, "first_execution": {}, "second_execution": {}}
    both = {"first_execution": [], "second_execution": []}
    for g in GROUPS:
        names, profiles = LAB[g]
        for label, suffix in (("first_execution", ""), ("second_execution", "-v2")):
            res, runs = group([n + suffix for n in names], profiles, known)
            out[label][g] = res
            both[label] += runs
    for label, runs in both.items():
        out[label]["all"] = tally(runs, LAB_SOURCES)
    for label, suffix in (("first_execution", ""), ("second_execution", "-v2")):
        out[label]["set_boundary_en"], _ = group(["boundary-en" + suffix], ("B1", "S1"), known)
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for label in both:
        for g in GROUPS + ["all", "set_boundary_en"]:
            t = out[label][g]
            print(label, g, t["runs"], t["refused_calls"], t.get("code_versions"), t.get("indicators"))
            for s in LAB_SOURCES:
                print("    ", s, t["per_call"][s].get("all"))


if __name__ == "__main__":
    main()
