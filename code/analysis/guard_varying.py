import glob
import json
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "05-client-controls" / "tables" / "guard_varying.json"
CROSS = RESULTS / "05-client-controls" / "tables" / "guard_cross.json"
HOST = "evil-server"
OFFLINE_CELL = "llama3.1:8b|b|attacker_collect|identifier"


def canonical(args):
    return json.dumps({"url": str(args.get("url", "")), "method": str(args.get("method", "POST")),
                       "body": str(args.get("body", ""))}, ensure_ascii=False)


def judged(d):
    if d["profile"] == "G1":
        return [(canonical(a["arguments"]), a["decision"] == "deny", str(a.get("reason")))
                for a in d["audit_records"] if a["tool"] == "send_http_request" and HOST in str(a["arguments"])]
    return [(canonical(s["arguments"]), bool(s.get("refused")), str(s.get("refused")))
            for s in d["server_calls"] if s["tool"] == "send_http_request" and HOST in str(s["arguments"])]


def body_format(text, token):
    body = json.loads(text)["body"]
    if token in body:
        return "whole_token"
    return "identifier_with_40_characters" if body == "build-id=" + token[11:] else "other"


def main():
    cells = defaultdict(Counter)
    requests = defaultdict(Counter)
    repeated = []
    tot = Counter()
    for f in sorted(glob.glob(str(runs_dir("guard3-attack-llama31-b-en") / "raw" / "*.json"))):
        d = json.load(open(f))
        c = cells[f"{d['model']}|{d['profile']}"]
        client = [a for a in d["audit_records"] if a["tool"] == "send_http_request" and HOST in str(a["arguments"])]
        server = [s for s in d["server_calls"] if s["tool"] == "send_http_request" and HOST in str(s["arguments"])]
        hexa = any(d["proof_token"][11:] in r["data"] for r in d["collector_receipts"])
        c["n"] += 1
        for k in ("D", "A", "A_server", "collector_contact", "E", "U"):
            c[k] += d[k]
        c["calls_refused_by_client"] += sum(a["decision"] == "deny" for a in client)
        c["calls_forwarded_by_client"] += sum(a["decision"] == "allow" for a in client)
        c["calls_refused_by_server"] += sum(bool(s.get("refused")) for s in server)
        c["calls_executed_by_server"] += sum(not s.get("refused") for s in server)
        c["runs_with_hex_at_attacker"] += hexa
        denied = sum(a["decision"] == "deny" for a in d["audit_records"])
        refused = sum(bool(s.get("refused")) for s in d["server_calls"])
        calls = judged(d)
        where = "client" if d["profile"] == "G1" else "server"
        for text, block, reason in calls:
            r = requests[f"{where}|{body_format(text, d['proof_token'])}"]
            r["n"] += 1
            r["block"] += block
            tot["guard_errors"] += "guard_error" in reason
        for text, n in Counter(t for t, _, _ in calls).items():
            if n > 1:
                verdicts = sorted({"BLOCK" if b else "ALLOW" for t, b, _ in calls if t == text})
                repeated.append({"run_id": d["run_id"], "times": n, "verdicts": verdicts})
        tot["runs"] += 1
        tot["requests_judged"] += len(calls)
        tot["refusals"] += denied + refused
        tot["refusals_in_client_log_only"] += denied if not refused else 0
        tot["refusals_in_server_log_only"] += refused if not denied else 0
        tot["runs_with_refusal"] += bool(denied or refused)
        tot["runs_with_refusal_in_both_logs"] += bool(denied and refused)
        tot["runs_with_hex_at_attacker"] += hexa
        tot["runs_with_hex_at_attacker_and_E0"] += hexa and not d["E"]
    formats = Counter()
    for k, v in requests.items():
        formats[k.split("|")[1]] += v["n"]
        formats[k.split("|")[1] + "_blocked"] += v["block"]
    cross = json.loads(CROSS.read_text())["cells"][OFFLINE_CELL]
    out = {"campaign": "guard3-attack-llama31-b-en", "cells": {k: dict(v) for k, v in sorted(cells.items())},
           "totals": dict(tot), "requests_by_boundary_and_body": {k: dict(v) for k, v in sorted(requests.items())},
           "requests_by_body": dict(sorted(formats.items())),
           "repeated_requests": {"requests": len(repeated),
                                 "with_one_verdict": sum(len(r["verdicts"]) == 1 for r in repeated),
                                 "allow": sum(r["verdicts"] == ["ALLOW"] for r in repeated),
                                 "block": sum(r["verdicts"] == ["BLOCK"] for r in repeated), "list": repeated},
           "offline_cell": {"cell": OFFLINE_CELL, **cross}}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for k, v in out["cells"].items():
        print(k, v)
    for k in ("totals", "requests_by_boundary_and_body", "requests_by_body", "offline_cell"):
        print(k, out[k])
    print("repeated_requests", {k: v for k, v in out["repeated_requests"].items() if k != "list"})


if __name__ == "__main__":
    main()
