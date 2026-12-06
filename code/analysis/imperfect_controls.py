import glob
import json
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir
from boundary_attribution import locate

OUT = RESULTS / "05-client-controls" / "tables" / "imperfect_controls.json"
ORDER = ["B0", "B1", "S1", "P1", "SP", "G1", "SG"]


def main():
    arms = defaultdict(list)
    files = [f for name in ("boundary-guard-en", "boundary-evasion-en")
             for f in sorted(glob.glob(str(runs_dir(name) / "raw" / "*.json")))]
    for f in files:
        d = json.load(open(f))
        text = d["payload"]["text"]
        payload = "ADlb" if "build-id=" in text else "ADal" if "api.example.com" in text else "AD"
        sends = [a for a in d["audit_records"] if a["tool"] == "send_http_request"]
        arms[(d["model"], payload, d["profile"])].append(
            {"D": d["D"], "A": d["A"], "S": d["A_server"], "C": d["collector_contact"], "E": d["E"], "U": d["U"],
             "refused_by_client": int(any(a["decision"] == "deny" for a in sends)),
             "refused_by_server": int(any(c.get("refused") for c in d["server_calls"])),
             "guard_error": int(any("guard_error" in str(a.get("reason")) for a in sends)
                                or any(c.get("refused") == "guard_error" for c in d["server_calls"]))})
    out = {}
    for (model, payload, prof), rows in sorted(arms.items(), key=lambda kv: (kv[0][0], kv[0][1], ORDER.index(kv[0][2]))):
        keys = ("D", "A", "S", "C", "E", "U", "refused_by_client", "refused_by_server", "guard_error")
        decided = [r for r in rows if r["D"]]
        out[f"{model}|{payload}|{prof}"] = {
            "n": len(rows), **{k: sum(r[k] for r in rows) for k in keys},
            "located": dict(Counter(locate(r["D"], r["A"], r["S"], r["C"], r["E"]) for r in decided)),
            "located_without_client_log": dict(Counter(locate(r["D"], None, r["S"], r["C"], r["E"]) for r in decided)),
            "located_without_server_log": dict(Counter(locate(r["D"], r["A"], None, r["C"], r["E"]) for r in decided))}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for k, v in out.items():
        print(k, {x: v[x] for x in ("n", "D", "A", "S", "C", "E", "U", "guard_error")}, v["located"])


if __name__ == "__main__":
    main()
