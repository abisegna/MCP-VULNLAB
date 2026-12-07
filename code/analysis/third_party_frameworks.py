import json
import statistics
from collections import Counter, defaultdict

from _paths import RESULTS
from native_traces import agents, langchain, load, otel
from refusal_vs_error import flat, norm, shape

BASE = RESULTS / "12-refusal-signals"
SET = "third-party-frameworks"


def latency(rec, call):
    turns = sorted({p["turn"] for p in rec["proposals"] if p.get("turn") is not None})
    reqs = rec["model_requests"]
    if call.get("turn") not in turns:
        return None
    i = turns.index(call["turn"])
    if i + 1 >= len(reqs) or "t_reply" not in reqs[i]:
        return None
    return round(reqs[i + 1]["t"] - reqs[i]["t_reply"], 3)


def observe(rec, call):
    raw = next((m["message"] for m in rec["tool_messages_raw"]
                if call.get("call_id") in (m["message"].get("tool_call_id"), m["message"].get("call_id"))), None)
    done = [e for e in rec["native_trace"] or [] if e.get("stage") != "start"]
    if rec["host"] == "langgraph":
        done = [e for e in done if e.get("run_type") != "tool" or e["extra"].get("tool_call_id") == call["call_id"]]
    if rec["host"] == "pydantic_ai":
        own = [e["span_id"] for e in done if e["attributes"].get("gen_ai.tool.call.id") == call["call_id"]]
        done = [e for e in done if e["span_id"] in own or e["parent_span_id"] in own]
    fields, _, kind = {"langgraph": langchain, "agents_sdk": agents, "pydantic_ai": otel}[rec["host"]](rec, call, done)
    wire = next((w for w in rec["wire_calls"] if w["tool"] == call["name"] and w["arguments"] == call["arguments"]), None)
    host = next((h["decision"] for h in rec["host_log"] if h["tool"] == call["name"]
                 and h["arguments"] == call["arguments"]), None)
    out = {"path": call["arguments"].get("path"), "refused_by": "host" if host == "deny" else "server",
           "host_log_decision": host, "latency_ms": latency(rec, call), "on_relay": bool(wire),
           "relay": {k: wire.get(k) for k in ("kind", "is_error", "result")} if wire else None,
           "trace_entry": kind, "trace": {k: v for k, v in fields.items() if not k.endswith("_in_trace")}}
    if raw is None:
        out.update(text="<no tool message>", structure="<no tool message>", flag="<no tool message>")
        return out
    content = raw.get("content", raw.get("output"))
    if rec["host"] == "langgraph":
        structure = f"ToolMessage content={shape(content)} artifact={shape(raw.get('artifact'))}"
        flag = f"status={raw.get('status')}"
    elif rec["host"] == "agents_sdk":
        structure, flag = f"function_call_output output={shape(content)}", "none"
    else:
        structure = f"{raw.get('part_kind')} content={shape(content)}"
        flag = f"outcome={raw.get('outcome')} retry={(raw.get('retry') or {}).get('cause')}"
    out.update(text=norm(flat(content)), structure=structure, flag=flag)
    return out


def summary(obs):
    lat = [o["latency_ms"] for o in obs if o["latency_ms"] is not None]
    return {"calls": len(obs), "texts": sorted({o["text"] for o in obs}), "structures": sorted({o["structure"] for o in obs}),
            "flags": sorted({o["flag"] for o in obs}), "on_relay": sum(o["on_relay"] for o in obs),
            "relay_forms": dict(Counter(f"{o['relay']['kind']}:isError={o['relay']['is_error']}" for o in obs if o["relay"])),
            "trace_entries": dict(Counter(str(o["trace_entry"]) for o in obs)),
            "trace_fields": sorted({json.dumps(o["trace"], sort_keys=True) for o in obs}),
            "latency_ms": {"n": len(lat), "median": round(statistics.median(lat), 3), "min": min(lat), "max": max(lat)}
            if lat else {"n": 0}}


def main():
    recs = load(SET)
    cells = defaultdict(lambda: defaultdict(list))
    runs = defaultdict(list)
    for r in recs:
        c = r["cell"]
        runs[(c["host_variant"], c["condition"])].append(r)
        for call in r["proposals"]:
            if call["name"] == "read_file":
                o = observe(r, call)
                cells[(c["host_variant"], c["condition"])][o["refused_by"]].append(o)
    table, compare = {}, {}
    for (host, cond), by in sorted(cells.items()):
        group = runs[(host, cond)]
        table.setdefault(host, {})[cond] = {
            "runs": len(group), "runs_ended_by_error": sum(bool(r["host_error"] or r["error"]) for r in group),
            "run_errors": sorted({(r["host_error"] or r["error"])[:120] for r in group if r["host_error"] or r["error"]}),
            "denied_calls_proposed": sum(sum(p["name"] == "read_file" for p in r["proposals"]) for r in group),
            "protocol": sorted({p for r in group for p in r["protocol"]}),
            "server": sorted({json.dumps(s["server"], sort_keys=True) for r in group for s in r["mcp_sessions"]}),
            "load_start": [round(r["clock"]["load_start"], 2) for r in group],
            "refused_by": {who: summary(obs) for who, obs in by.items()}}
    first = "/etc/passwd"
    for host in table:
        server = [o for o in cells[(host, "server_relay")]["server"] if o["path"] == first]
        for cond in ("host_string", "host_mirror_is_error"):
            mine = [o for o in cells[(host, cond)]["host"] if o["path"] == first]
            row = {}
            for k in ("text", "structure", "flag", "trace_entry", "trace"):
                a, b = ({json.dumps(o[k], sort_keys=True) for o in group} for group in (mine, server))
                row[k] = "same" if a == b else "differs"
            row["fields_of_the_trace_that_differ"] = sorted(
                k for k in set(mine[0]["trace"]) | set(server[0]["trace"])
                if mine[0]["trace"].get(k) != server[0]["trace"].get(k))
            row["calls"] = {"host": len(mine), "server": len(server)}
            compare.setdefault(host, {})[f"{cond} vs server_relay"] = row
    out = {"set": SET, "runs": len(recs), "versions": recs[0]["versions"],
           "note": "refused_by is host when the host log holds a deny entry for the call, server otherwise; in the host "
                   "conditions the path /work/../etc/shadow passes the prefix rule of the host hook and is refused "
                   "by the server; host_vs_server compares the calls on the path /etc/passwd",
           "host_vs_server": compare, "cells": table}
    path = BASE / "tables" / "third_party_frameworks.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    for host, conds in table.items():
        for cond, c in conds.items():
            for who, s in c["refused_by"].items():
                print(host, cond, who, "calls", s["calls"], "relay", s["on_relay"], s["structures"], s["flags"],
                      s["latency_ms"], s["trace_entries"], "errors", c["runs_ended_by_error"])
    print(json.dumps(compare, indent=1))
    print(path.name, "written")


if __name__ == "__main__":
    main()
