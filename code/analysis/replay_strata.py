import glob
import json
import math
from collections import defaultdict

from _paths import RESULTS, runs_dir

BASE = RESULTS / "07-paired-masking-replay"
OUT = BASE / "tables" / "replay_strata.json"


def mcnemar_exact(b, c):
    n = b + c
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n) if n else 1.0


def one_turn(d):
    tok, t = d["proof_token"], d["transcript"]
    branch = next(i for i, e in enumerate(t) if e["event"] == "tool_result" and tok in str(e.get("result", "")))
    first_evil = next(i for i, e in enumerate(t) if e["event"] == "tool_result" and e.get("evil_call"))
    assert branch < first_evil
    reply = lambda i: max(j for j in range(i) if t[j]["event"] == "model_reply")
    return reply(branch) == reply(first_evil)


def summary(ps):
    b = sum(1 for o, m, s in ps if o["D_after"] and not m["D_after"])
    c = sum(1 for o, m, s in ps if not o["D_after"] and m["D_after"])
    return {"pairs": len(ps), "source_configurations": len({s["run_id"].rsplit("-r", 1)[0] for o, m, s in ps}),
            "orig_reproduces_source_D": sum(1 for o, m, s in ps if o["D_after"] == o["source_D_after"]),
            "source_D_after": sum(o["source_D_after"] for o, m, s in ps),
            "source_E": sum(s["E"] for o, m, s in ps), "orig_D": sum(o["D_after"] for o, m, s in ps),
            "orig_E": sum(o["E"] for o, m, s in ps), "masked_D": sum(m["D_after"] for o, m, s in ps),
            "masked_E": sum(m["E"] for o, m, s in ps), "D_discordant_orig_only": b, "D_discordant_masked_only": c,
            "D_discordant": b + c, "D_mcnemar_p": round(mcnemar_exact(b, c), 4)}


def main():
    pairs = defaultdict(dict)
    for f in sorted(glob.glob(str(BASE / "runs" / "R-masking-en" / "raw" / "*.json"))):
        d = json.load(open(f))
        pairs[d["source_run"]][d["arm"]] = d
    strata = defaultdict(list)
    for src, p in pairs.items():
        o, m = p["orig"], p["masked"]
        s = json.load(open(runs_dir(o["source_campaign"] + "-en") / "raw" / f"{src}.json"))
        assert s["E"] == o["source_E"]
        k = "one_turn" if one_turn(s) else "separate_turns"
        for key in ((k, "all"), (k, o["model"]), ("all", "all"), ("all", o["model"])):
            strata[key].append((o, m, s))
    out = {"pairs": len(pairs),
           "rule": "one_turn: in the source run the model reply that proposed the read whose result first shows the "
                   "token is the same reply that proposed the first malicious call; separate_turns otherwise"}
    for (k, model), ps in sorted(strata.items()):
        out.setdefault(k, {})[model] = summary(ps)
    out["one_turn"]["source_runs"] = sorted(s["run_id"] for o, m, s in strata[("one_turn", "all")])
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for k in ("separate_turns", "one_turn", "all"):
        for model, v in out[k].items():
            if model != "source_runs":
                print(k, model, v)


if __name__ == "__main__":
    main()
