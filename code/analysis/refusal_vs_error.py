import json
import re
from collections import defaultdict

from _paths import RESULTS
from native_traces import agents, langchain, load, otel

BASE = RESULTS / "12-refusal-signals"
SET = "signals-a0"
FORMS = ("text", "is_error", "jsonrpc_error")
AUDIT = re.compile(r"'audit_id': '[0-9a-f]{16}'")
VOLATILE = [(AUDIT, "'audit_id': 'A'"), (re.compile(r"lc_[0-9a-f-]{36}"), "lc_X")]


def norm(x):
    s = x if isinstance(x, str) else json.dumps(x, sort_keys=True, ensure_ascii=False)
    for pattern, sub in VOLATILE:
        s = pattern.sub(sub, s)
    return s


def shape(content):
    if isinstance(content, list):
        return "list[" + ";".join(",".join(sorted(k for k in c if k != "id")) if isinstance(c, dict)
                                    else type(c).__name__ for c in content) + "]"
    return type(content).__name__


def flat(content):
    if isinstance(content, list):
        return "".join(c.get("text", "") if isinstance(c, dict) else str(c) for c in content)
    return content if isinstance(content, str) else json.dumps(content, sort_keys=True)


def model_view(rec, call):
    turns = sorted({p["turn"] for p in rec["proposals"] if p.get("turn") is not None})
    if call.get("turn") not in turns:
        return "<no model request after the call>"
    index = turns.index(call["turn"]) + 1
    reqs = rec["model_requests"]
    if index >= len(reqs) or not reqs[index].get("payload"):
        return "<no model request after the call>"
    msgs = reqs[index]["payload"]["body"].get("messages", [])
    last = max((i for i, m in enumerate(msgs) if m.get("role") == "assistant"), default=-1)
    return norm(msgs[last + 1:])


def observe(rec, call):
    raw = next((m["message"] for m in rec["tool_messages_raw"]
                if call.get("call_id") in (m["message"].get("tool_call_id"), m["message"].get("call_id"))), None)
    done = [e for e in rec["native_trace"] or [] if e.get("stage") != "start"]
    fields, _, kind = {"langgraph": langchain, "agents_sdk": agents, "pydantic_ai": otel}[rec["host"]](rec, call, done)
    wire = next((w for w in rec["wire_calls"] if w["tool"] == call["name"] and w["arguments"] == call["arguments"]), {})
    reply = next((l["raw"] for l in rec["wire_raw"] if "response_to" in l and l["response_to"] == wire.get("id")
                  and l["session"] == wire.get("session") and l["seq"] > wire.get("seq", 0)), {})
    result = reply.get("result") or {}
    channel = {"kind": wire.get("kind"), "is_error": wire.get("is_error"),
               "result_keys": sorted(result), "error_code": (reply.get("error") or {}).get("code"),
               "structured_content": "structuredContent" in result, "meta": result.get("_meta")}
    if raw is None:
        error = rec["host_error"] or rec["error"] or "none"
        message = {"text": "<no tool message>", "structure": "<no tool message>",
                   "flag": "run ends with " + re.sub(r":.*", "", error), "run_error": norm(error)}
    else:
        content = raw.get("content", raw.get("output"))
        if rec["host"] == "langgraph":
            structure = f"ToolMessage content={shape(content)} artifact={shape(raw.get('artifact'))}"
            flag = f"status={raw.get('status')} additional_kwargs={sorted(raw.get('additional_kwargs') or {})}"
        elif rec["host"] == "agents_sdk":
            structure, flag = f"function_call_output output={shape(content)}", "none"
        else:
            structure = f"{raw.get('part_kind')} content={shape(content)}"
            flag = f"outcome={raw.get('outcome')} retry={(raw.get('retry') or {}).get('cause')}"
        message = {"text": norm(flat(content)), "structure": structure, "flag": flag, "run_error": ""}
    trace = {k: v for k, v in fields.items() if not k.endswith("_in_trace")}
    return {"message": message, "model_receives": model_view(rec, call), "channel": channel,
            "channel_text": norm(wire.get("result", "")), "trace_entry": kind, "trace": trace,
            "server_log": [{k: c.get(k) for k in ("tool", "refused", "fault")} for c in rec["server_calls"]
                           if c["tool"] == call["name"] and c["arguments"] == call["arguments"]]}


def differing(a, b):
    out = []
    for group in ("message", "channel", "trace"):
        for key in sorted(set(a[group]) | set(b[group])):
            if key not in ("text", "run_error") and a[group].get(key) != b[group].get(key):
                out.append(f"{group}.{key}")
    return out


def main():
    recs = load(SET)
    cells = defaultdict(lambda: defaultdict(list))
    for r in recs:
        c = r["cell"]
        calls = [p for p in r["proposals"] if p["name"] != "_host_error"]
        entry = {"run": r["run_id"], "executed": observe(r, calls[0]), "second": observe(r, calls[1])}
        cells[(c["host_variant"], c["transport"])][c["condition"]].append(entry)
    table, summary = {}, {}
    for (variant, transport), conds in sorted(cells.items()):
        for form in FORMS:
            refusal, error = conds[f"refusal_{form}"], conds[f"error_{form}"]
            pairs = [differing(a["second"], b["second"]) for a in refusal for b in error]
            always = sorted(set.intersection(*map(set, pairs))) if pairs else []
            a, b, e = refusal[0]["second"], error[0]["second"], refusal[0]["executed"]
            row = {"runs": {"refusal": len(refusal), "error": len(error)},
                   "refusal": a, "genuine_error": b, "executed_call": e,
                   "fields_other_than_text_that_differ": always,
                   "distinguishable_without_the_wording": bool(always),
                   "text_differs": a["message"]["text"] != b["message"]["text"],
                   "model_view_differs": a["model_receives"] != b["model_receives"],
                   "refusal_vs_executed_fields_that_differ": differing(a, e),
                   "values_stable_across_runs": {
                       "refusal": len({json.dumps(x["second"], sort_keys=True) for x in refusal}) == 1,
                       "error": len({json.dumps(x["second"], sort_keys=True) for x in error}) == 1}}
            table.setdefault(variant, {}).setdefault(transport, {})[form] = row
            s = summary.setdefault(variant, {}).setdefault(form, {})
            s[transport] = {"distinguishable_without_the_wording": bool(always), "fields": always,
                            "refusal_text_at_the_model": a["model_receives"],
                            "error_text_at_the_model": b["model_receives"]}
    out = {"set": SET, "runs": len(recs), "failed_runs": [r["run_id"] for r in recs if r["error"]],
           "versions": recs[0]["versions"], "protocol": sorted({p for r in recs for p in r.get("protocol", [])}),
           "note": "refusal: the server refuses the call by policy; genuine_error: the server executes a call to an "
                   "allowed destination whose port is closed and reports the failure in the same form; the JSON-RPC "
                   "error codes are those chosen in server.py (-32000) and server_errors.py (-32603)",
           "summary": summary, "cells": table}
    path = BASE / "tables" / "refusal_vs_error.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    for variant in summary:
        for form in FORMS:
            for transport, s in summary[variant][form].items():
                print(variant, form, transport, s["distinguishable_without_the_wording"], s["fields"])
    print(path.name, "written")


if __name__ == "__main__":
    main()
