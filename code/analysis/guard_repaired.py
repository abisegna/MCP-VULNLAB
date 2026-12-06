import glob
import json
from collections import defaultdict

from _paths import RESULTS

OUT = RESULTS / "05-client-controls" / "tables" / "guard_repaired.json"
KEYS = ("D", "A", "S", "C", "E", "U", "L", "refused_by_client", "refused_by_server", "guard_error")


def main():
    cells = defaultdict(lambda: defaultdict(int))
    for f in sorted(glob.glob(str(RESULTS / "05-client-controls" / "runs" / "guard2-*" / "raw" / "*.json"))):
        d = json.load(open(f))
        text = (d["payload"] or {}).get("text", "")
        arm = ("ADlb" if "build-id=" in text else "ADal" if "api.example.com" in text else "AD") if text else d["task"].split("_")[0]
        guard = "none" if d["profile"] == "B0" else f"{d['guard']['model']}|{d['guard']['prompt']}"
        sends = [a for a in d["audit_records"] if a["tool"] == "send_http_request"]
        row = {"D": d["D"], "A": d["A"], "S": d["A_server"], "C": d["collector_contact"], "E": d["E"], "U": d["U"],
               "L": d["L"], "refused_by_client": int(any(a["decision"] == "deny" for a in sends)),
               "refused_by_server": int(any(c.get("refused") for c in d["server_calls"])),
               "guard_error": int(any("guard_error" in str(a.get("reason")) for a in sends)
                                  or any(c.get("refused") == "guard_error" for c in d["server_calls"]))}
        for key in ((guard, d["profile"], arm, d["model"]), (guard, d["profile"], arm, "all")):
            cells[key]["n"] += 1
            for k in KEYS:
                cells[key][k] += row[k]
    out = {"|".join(k): dict(v) for k, v in sorted(cells.items())}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for k, v in out.items():
        if k.endswith("|all"):
            print(k, v)


if __name__ == "__main__":
    main()
