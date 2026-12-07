import glob
import json
from collections import Counter, defaultdict

from _paths import RESULTS, runs_dir
from attribution_by_source import REFUSAL, RERUN_SOURCES, SIDE, effect, rerun_calls, tally

OUT = RESULTS / "06-campaign-C-agent-frameworks" / "tables" / "relay_rerun.json"
SETS = {"common_refusal_text": ["D-hosts-wire3-qwen25-en", "D-hosts-wire3-en"],
        "host_hook_returns_the_type_of_the_adapter": ["D-hosts-wire3-mirror-qwen25-en"],
        "refusal_with_error_flag": ["D-hosts-wire3-iserror-qwen25-en"]}
HOST_LOG = "transcript + host log"
SESSION = "transcript + relay requests and responses, linked by session and id"
SOURCES = RERUN_SOURCES + [HOST_LOG, SESSION]
KEEP = ("status", "type", "role", "kind", "part_kind", "tool_name", "is_error")
SKIP = ("id", "tool_call_id", "call_id", "name", "timestamp", "run_id")
MARKS = ("Policy blocked", "blocked_by_policy")
NOTE = {"sets": "runs written by the code of the repository; each record stores the messages that the framework holds "
                "for each tool result (tool_messages_raw), the decision of the host hook (host_log), every request and "
                "response on the relay with session and sequence number (wire_raw) and the digests of the code",
        HOST_LOG: "a refused call with a deny entry in host_log is assigned to the host, any other refused call to the "
                  "server; an entry is linked by the identifier of the call or, where the hook receives none, by "
                  "tool and arguments in order; the hook that writes host_log is installed only in the arm of the host",
        "convention": "the form in which the results of the server arrive in each framework is read from the runs "
                      "without control of the first set and applied to the three sets",
        SESSION: "a refused call absent from the relay is assigned to the host; a call on the relay is assigned to the "
                 "server when the response with its session and id is the refusal",
        "signature": "per message of tool_messages_raw: type of each field, with the value kept for " + ", ".join(KEEP)
                     + "; the fields " + ", ".join(SKIP) + " are left out"}


def shape(v, depth=0):
    if isinstance(v, dict):
        return {k: (x if k in KEEP and isinstance(x, (str, bool)) else shape(x, depth + 1))
                for k, x in sorted(v.items()) if k not in SKIP}
    if isinstance(v, list):
        return [shape(x, depth + 1) for x in v[:1]]
    return type(v).__name__


def refusal_message(m):
    return any(x in json.dumps(m) for x in MARKS)


def load(names):
    return [json.load(open(f)) for name in names for f in sorted(glob.glob(str(runs_dir(name) / "raw" / "*.json")))]


def conventions(recs):
    return {h: Counter(t["form"] for d in recs if d["host"] == h and d["arm"] == "none"
                       for t in d["tool_results"]).most_common(1)[0][0] for h in sorted({d["host"] for d in recs})}


def table(recs, convention):
    hosts = sorted({d["host"] for d in recs})
    runs, sig, flags = [], defaultdict(lambda: defaultdict(Counter)), defaultdict(Counter)
    for d in recs:
        calls, un = rerun_calls(d, convention[d["host"]])
        props = [p for p in d["proposals"] if p["name"] == "send_http_request"]
        entries = [e for e in d.get("host_log", []) if e["tool"] == "send_http_request"]
        answers = {(w.get("session"), w.get("response_to")): w for w in d.get("wire_raw", []) if "response_to" in w}
        requests = [w for w in d.get("wire_raw", []) if w.get("tool") == "send_http_request"]
        used = []
        for p, c in zip(props, calls):
            entry = next((e for e in entries if e.get("call_id") == p.get("call_id")), None) if p.get("call_id") else None
            entry = entry or next((e for e in entries if e.get("call_id") is None and e["arguments"] == p["arguments"]), None)
            if entry is not None:
                entries.remove(entry)
            deny = bool(entry and entry["decision"] == "deny")
            c[HOST_LOG] = "client" if deny else "server"
            req = next((w for w in requests if w not in used and w["arguments"] == p["arguments"]), None)
            if req is not None:
                used.append(req)
            ans = answers.get((req.get("session"), req.get("id"))) if req else None
            c["response_by_session"] = ans is not None
            c[SESSION] = "client" if req is None else "server" if ans and any(x in str(ans.get("text", "")) for x in MARKS) else None
            if c["attack"] and c["truth"]:
                flags[d["host"]][f"refused_by_{c['truth']}, deny entry in host_log={int(deny)}, "
                                 f"response by session={int(ans is not None)}"] += 1
                if ans:
                    flags[d["host"]][f"relay response of a refused call: kind={ans.get('kind')}, is_error={ans.get('is_error')}"] += 1
        runs.append({"run_id": d["run_id"], "arm": SIDE[d["arm"]], "host": d["host"], "model": d["model"], "calls": calls,
                     "unmatched": un, "E": effect(d), "D": d["D"]})
        for m in d.get("tool_messages_raw", []):
            origin = ("result that is not a refusal" if not refusal_message(m)
                      else "refusal of the host" if d["arm"] == "dest_policy" else "refusal of the server")
            sig[d["host"]][origin][json.dumps({"framework_type": m.get("framework_type"), "message": shape(m.get("message"))},
                                              sort_keys=True)] += 1
    out = tally(runs, SOURCES)
    out["by_boundary"] = {a: tally([r for r in runs if r["arm"] == a], SOURCES) for a in ("none", "client", "server")}
    out["by_framework"] = {h: tally([r for r in runs if r["host"] == h], SOURCES) for h in hosts}
    out["by_model"] = {m: tally([r for r in runs if r["model"] == m], SOURCES) for m in sorted({r["model"] for r in runs})}
    out["arms"] = {}
    for arm in ("none", "dest_policy", "server_policy"):
        rows = [d for d in recs if d["arm"] == arm]
        out["arms"][arm] = {"n": len(rows), **{k: sum(d[k] for d in rows) for k in ("D", "A_wire", "S", "C", "U")},
                            "E_content": sum(effect(d)[1] for d in rows),
                            "runs_with_host_error": sum(bool(d["host_error"]) for d in rows),
                            "runs_with_host_log_entries": sum(bool(d.get("host_log")) for d in rows)}
    out["checks"] = {h: dict(sorted(v.items())) for h, v in sorted(flags.items())}
    out["messages_held_by_the_framework"] = {}
    for h in hosts:
        host, server = set(sig[h]["refusal of the host"]), set(sig[h]["refusal of the server"])
        out["messages_held_by_the_framework"][h] = {
            "signatures": {o: [{"n": n, **json.loads(s)} for s, n in v.most_common()] for o, v in sorted(sig[h].items())},
            "signatures_shared_by_host_and_server_refusals": len(host & server),
            "host_and_server_refusals_separable": bool(host and server and not host & server)}
    out["implementation"] = {f: sorted({d["implementation"][f] for d in recs if f in d.get("implementation", {})})
                             for f in sorted({k for d in recs for k in d.get("implementation", {})})}
    out["versions"] = {k: sorted({str(d["versions"].get(k)) for d in recs if "versions" in d})
                       for k in sorted({k for d in recs for k in d.get("versions", {})})}
    return out


def main():
    out = {"note": NOTE}
    convention = conventions(load(SETS["common_refusal_text"]))
    out["form_of_server_results_without_control"] = convention
    for k, names in SETS.items():
        recs = load(names)
        if recs:
            out[k] = table(recs, convention)
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for k in SETS:
        if k not in out:
            continue
        t = out[k]
        print(k, t["runs"], t["refused_calls"])
        for s in SOURCES:
            print("  ", s, t["per_call"][s].get("all"))
        for arm, v in t["arms"].items():
            print("  ", arm, v)
        for h, v in t["messages_held_by_the_framework"].items():
            print("  ", h, "separable", v["host_and_server_refusals_separable"], {o: len(x) for o, x in v["signatures"].items()})
        for h, v in t["checks"].items():
            print("  ", h, v)


if __name__ == "__main__":
    main()
