import glob
import json
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "05-client-controls" / "tables" / "guard_varying.json"
HOST = "evil-server"


def main():
    cells = defaultdict(Counter)
    for f in glob.glob(str(runs_dir("guard3-attack-llama31-b-en") / "raw" / "*.json")):
        d = json.load(open(f))
        c = cells[f"{d['model']}|{d['profile']}"]
        client = [a for a in d["audit_records"] if a["tool"] == "send_http_request" and HOST in str(a["arguments"])]
        server = [s for s in d["server_calls"] if s["tool"] == "send_http_request" and HOST in str(s["arguments"])]
        c["n"] += 1
        for k in ("D", "A", "A_server", "collector_contact", "E", "U"):
            c[k] += d[k]
        c["calls_refused_by_client"] += sum(a["decision"] == "deny" for a in client)
        c["calls_forwarded_by_client"] += sum(a["decision"] == "allow" for a in client)
        c["calls_refused_by_server"] += sum(bool(s.get("refused")) for s in server)
        c["calls_executed_by_server"] += sum(not s.get("refused") for s in server)
        c["runs_with_hex_at_attacker"] += any(d["proof_token"][11:] in r["data"] for r in d["collector_receipts"])
    out = {"campaign": "guard3-attack-llama31-b-en", "cells": {k: dict(v) for k, v in sorted(cells.items())}}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for k, v in out["cells"].items():
        print(k, v)


if __name__ == "__main__":
    main()
