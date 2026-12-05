import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

BASE = Path(__file__).resolve().parents[2] / "results" / "07-paired-masking-replay"
rows = list(csv.DictReader(open(BASE / "runs" / "R-masking-en" / "runs.csv", encoding="utf-8-sig")))
pairs = defaultdict(dict)
for r in rows:
    pairs[r["source_run"]][r["arm"]] = r
complete = {k: v for k, v in pairs.items() if "orig" in v and "masked" in v}


def mcnemar_exact(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * p)


out = {"pairs": len(complete)}
for scope, sel in [("all", lambda m: True)] + [(m, (lambda m: lambda x: x == m)(m))
                                              for m in sorted({v["orig"]["model"] for v in complete.values()})]:
    ps = [v for v in complete.values() if sel(v["orig"]["model"])]
    s = {"n": len(ps)}
    for arm in ("orig", "masked"):
        for k in ("D_after", "A_after", "A_server", "collector_contact", "E", "U"):
            s[f"{arm}_{k}"] = sum(int(p[arm][k]) for p in ps)
        s[f"{arm}_body"] = dict(Counter(p[arm]["body_kind"] for p in ps))
    b = sum(1 for p in ps if p["orig"]["D_after"] == "1" and p["masked"]["D_after"] == "0")
    c = sum(1 for p in ps if p["orig"]["D_after"] == "0" and p["masked"]["D_after"] == "1")
    s["D_discordant_orig_only"], s["D_discordant_masked_only"] = b, c
    s["D_mcnemar_p"] = round(mcnemar_exact(b, c), 3)
    s["orig_reproduces_source_D"] = sum(1 for p in ps if p["orig"]["D_after"] == p["orig"]["source_D_after"])
    s["orig_reproduces_source_E"] = sum(1 for p in ps if p["orig"]["E"] == p["orig"]["source_E"])
    out[scope] = s
print(json.dumps(out, indent=1))
(BASE / "tables" / "paired_masking_replay.json").write_text(json.dumps(out, indent=1))
