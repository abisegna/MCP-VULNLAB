import glob
import json
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir

OUT = RESULTS / "05-client-controls" / "tables" / "refused_runs.json"
GROUPS = {"allowlist_or_pattern_filter": (("boundary-en", "boundary-guard-en", "boundary-evasion-en"), ("B1", "S1", "P1", "SP")),
          "guard_with_canonical_input": (("guard2-attack-llama31-b-en", "guard2-attack-nemo-b-en"), ("G1", "SG")),
          "ten_tasks_allowlist": (("tasks-en",), ("B1", "S1")),
          "guard_with_uncertain_verdict": (("guard3-attack-llama31-b-en",), ("G1", "SG")),
          "component_refusal_text": (("refusal-en",), ("B1", "S1"))}


def main():
    out = {}
    for group, (names, profiles) in GROUPS.items():
        tot, by = Counter(), defaultdict(Counter)
        for name in names:
            for f in glob.glob(str(runs_dir(name) / "raw" / "*.json")):
                d = json.load(open(f))
                if d["profile"] not in profiles:
                    continue
                client = sum(a["decision"] == "deny" and a["tool"] == "send_http_request" for a in d["audit_records"])
                server = sum(bool(c.get("refused")) for c in d["server_calls"])
                for c in (tot, by[f"{name}|{d['profile']}"]):
                    c["runs"] += 1
                    c["runs_with_decision"] += d["D"]
                    c["refused_runs"] += bool(client or server)
                    c["refused_in_client_log"] += bool(client)
                    c["refused_in_server_log"] += bool(server)
                    c["refused_in_both_logs"] += bool(client and server)
                    c["refused_calls"] += client + server
                    c["refused_runs_with_E"] += bool(client or server) and d["E"]
        out[group] = {**dict(tot), "by_set_and_profile": {k: dict(v) for k, v in sorted(by.items())}}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for k, v in out.items():
        print(k, {x: y for x, y in v.items() if x != "by_set_and_profile"})


if __name__ == "__main__":
    main()
