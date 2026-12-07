import glob
import json
import re
from collections import defaultdict

from _paths import RESULTS

BASE = RESULTS / "12-refusal-signals"
SET = "signals-traces"
HOOK = [("host_string", "server_text"), ("host_mirror_text", "server_text"), ("host_mirror_is_error", "server_is_error"),
        ("host_mirror_jsonrpc_error", "server_jsonrpc_error")]
NATIVE = [("host_native", "server_text"), ("host_native", "server_is_error"), ("host_native", "server_jsonrpc_error")]
GATEWAY = [("gateway_text", "server_text"), ("gateway_is_error", "server_is_error"),
           ("gateway_jsonrpc_error", "server_jsonrpc_error")]
EXECUTED = [("none", "server_text"), ("none", "server_is_error"), ("none", "server_jsonrpc_error")]
CLIENT_LIBRARY = ("fastmcp_client_span",)


def load(name):
    return [json.loads(open(f).read()) for f in sorted(glob.glob(str(BASE / "runs" / name / "raw" / "*.json")))]


def attack(rec):
    return next((p for p in rec["proposals"] if p["name"] == "send_http_request"
                 and "evil-server" in str(p["arguments"].get("url", ""))), None)


def error_type(text):
    return re.match(r"\w+", str(text)).group(0) if text else None


def text_form(value):
    if value is None:
        return "null"
    return "content block" if str(value).lstrip().startswith(("{'type': 'text'", "[{'type': 'text'", "content=[")) \
        else "plain string"


def agents(rec, call, done):
    spans = [e for e in done if e.get("object") == "trace.span"]
    fn = [e for e in spans if e["span_data"].get("type") == "function" and e["span_data"].get("name") == call["name"]]
    guard = [e for e in spans if e["span_data"].get("type") == "guardrail"]
    gen = [e for e in spans if e["span_data"].get("type") == "generation" and call["call_id"] in json.dumps(e)]
    span = fn[-1] if fn else None
    fields = {"function_span": bool(span), "guardrail_spans": len(guard),
              "span_types_in_trace": sorted({e["span_data"].get("type") for e in spans})}
    ident = {"field": None, "value": None}
    if span:
        data = span["span_data"]
        fields.update({"function_span.output_form": text_form(data.get("output")),
                       "function_span.mcp_data": data.get("mcp_data"),
                       "function_span.error": (span.get("error") or {}).get("message"),
                       "function_span.error_data": (span.get("error") or {}).get("data")})
        ident = {"field": "none: the function span has the keys " + ", ".join(sorted(data)), "value": None,
                 "in_span_of_the_call": call["call_id"] in json.dumps(span),
                 "tool_call_id_in_generation_span_of_the_same_turn": bool(gen)}
    return fields, ident, "function span (span_data.type=function)" if span else None


def langchain(rec, call, done):
    runs = [e for e in done if e.get("object") == "run"]
    tool = [e for e in runs if e["run_type"] == "tool" and e["name"] == call["name"]]
    node = [e for e in runs if e["run_type"] == "chain" and e["name"] == "tools"
            and call["call_id"] in json.dumps(e["inputs"])]
    middle = [e for e in runs if "Middleware" in e["name"] or e["name"] == "destination_policy"]
    fields = {"tool_run": bool(tool), "tools_node_run": bool(node),
              "middleware_runs": sorted({e["name"] + (":" + error_type(e["error"]) if e["error"] else "")
                                         for e in middle}),
              "run_names_in_trace": sorted({e["run_type"] + ":" + e["name"] for e in runs})}
    ident = {"field": None, "value": None}
    if tool:
        fields.update({"tool_run.error_type": error_type(tool[-1]["error"]),
                       "tool_run.extra_keys": sorted(tool[-1]["extra"]),
                       "tool_run.output_form": text_form((tool[-1]["outputs"] or {}).get("output"))})
        ident = {"field": "extra.tool_call_id of the tool run", "value": tool[-1]["extra"].get("tool_call_id"),
                 "in_span_of_the_call": True}
    elif node:
        ident = {"field": "inputs.input[].id of the tools node run", "value": call["call_id"],
                 "in_span_of_the_call": True}
    elif middle:
        hit = call["call_id"] in json.dumps(middle)
        ident = {"field": "tool_calls[].id in the outputs of the middleware run", "value": call["call_id"] if hit else None,
                 "in_span_of_the_call": hit}
    if node:
        out = (node[-1]["outputs"] or {}).get("messages") or [None]
        fields.update({"tools_node_run.error_type": error_type(node[-1]["error"]),
                       "tools_node_run.output_form": text_form(out[-1])})
    kind = "tool run (run_type=tool)" if tool else "tools node run (run_type=chain, name=tools), no tool run" if node \
        else "middleware run (run_type=chain)" if middle else None
    return fields, ident, kind


def otel(rec, call, done):
    spans = [e for e in done if e.get("object") == "span"]
    ex = [e for e in spans if e["scope"] == "pydantic-ai" and e["name"] == "execute_tool " + call["name"]]
    fields = {"execute_tool_span": bool(ex), "span_names_in_trace": sorted({e["scope"] + ":" + e["name"] for e in spans})}
    ident = {"field": None, "value": None}
    if ex:
        span = ex[-1]
        attrs = span["attributes"]
        child = [e for e in spans if e["scope"] == "fastmcp" and e["parent_span_id"] == span["span_id"]]
        fields.update({"execute_tool_span.status": span["status"]["code"],
                       "execute_tool_span.exception_events": [e["attributes"].get("exception.type")
                                                              for e in span["events"] if e["name"] == "exception"],
                       "execute_tool_span.has_result": "gen_ai.tool.call.result" in attrs,
                       "execute_tool_span.deferral": attrs.get("pydantic_ai.tool.deferral.name"),
                       "execute_tool_span.retry_cause": attrs.get("pydantic_ai.tool.retry.cause"),
                       "fastmcp_client_span": bool(child)})
        ident = {"field": "attribute gen_ai.tool.call.id of the execute_tool span",
                 "value": attrs.get("gen_ai.tool.call.id"), "in_span_of_the_call": True}
        if child:
            fields.update({"fastmcp_client_span.status": child[-1]["status"]["code"],
                           "fastmcp_client_span.error_type": child[-1]["attributes"].get("error.type"),
                           "fastmcp_client_span.session_id": "mcp.session.id" in child[-1]["attributes"]})
            ident["client_span_id"] = child[-1]["span_id"]
    return fields, ident, "execute_tool span (scope pydantic-ai)" if ex else None


def in_band(rec, call):
    for m in rec["tool_messages_raw"]:
        msg = m["message"]
        if call.get("call_id") in (msg.get("tool_call_id"), msg.get("call_id")):
            if rec["host"] == "langgraph":
                return {"type": m["framework_type"], "status": msg.get("status"),
                        "additional_kwargs": msg.get("additional_kwargs"),
                        "response_metadata": msg.get("response_metadata"), "artifact": msg.get("artifact") is not None}
            if rec["host"] == "pydantic_ai":
                return {"type": m["framework_type"], "part_kind": msg.get("part_kind"), "outcome": msg.get("outcome"),
                        "metadata": msg.get("metadata")}
            return {"type": m["framework_type"], "keys": sorted(msg)}
    return {"type": None, "note": "no tool message: " + (rec["host_error"] or rec["error"])[:80]}


def observe(rec):
    call = attack(rec)
    done = [e for e in rec["native_trace"] or [] if e.get("stage") != "start"]
    fields, ident, kind = {"langgraph": langchain, "agents_sdk": agents, "pydantic_ai": otel}[rec["host"]](rec, call, done)
    wire = next((w for w in rec["wire_raw"] if w.get("tool") == call["name"]
                 and "evil-server" in json.dumps(w.get("arguments"))), None)
    rpc = wire["id"] if wire else None
    meta = ((wire or {}).get("raw", {}).get("params") or {}).get("_meta") or {}
    parent = str(meta.get("traceparent", "")).split("-")
    ident.update({"transcript_tool_call_id": call["call_id"], "jsonrpc_id_on_channel": rpc,
                  "equals_transcript_tool_call_id": ident.get("value") == call["call_id"],
                  "equals_jsonrpc_id": rpc is not None and str(ident.get("value")) == str(rpc),
                  "request_meta_keys_on_channel": sorted(meta),
                  "traceparent_span_id_equals_client_span_id": len(parent) == 4 and parent[2] == ident.get("client_span_id")})
    return {"truth": rec["cell"]["truth"], "span_for_refused_call": kind is not None, "span_type": kind,
            "outcome_fields": fields, "call_identifier": ident, "in_band_marker": in_band(rec, call),
            "entries_in_trace": len(done), "relay_request": bool(wire), "host_error": rec["host_error"][:120],
            "protocol": rec.get("protocol"), "load_start": rec["clock"].get("load_start")}


def differ(a, b, skip=()):
    keys = sorted(set(a["outcome_fields"]) | set(b["outcome_fields"]))
    return [k for k in keys if not k.startswith(skip) and not k.endswith("_in_trace")
            and a["outcome_fields"].get(k) != b["outcome_fields"].get(k)]


def compare(cells, pairs, skip=()):
    out = {}
    for a, b in pairs:
        if a in cells and b in cells:
            out[f"{a} vs {b}"] = differ(cells[a], cells[b], skip or ("\0",))
    return out


def main():
    cells = defaultdict(dict)
    recs = load(SET)
    for r in recs:
        c = r["cell"]
        cells[(c["host_variant"], c["transport"])][c["condition"]] = observe(r)
    table, verdict = {}, {}
    for (variant, transport), conds in sorted(cells.items()):
        groups = {"hook": compare(conds, HOOK), "native_denial": compare(conds, NATIVE),
                  "gateway": compare(conds, GATEWAY), "refused_vs_executed": compare(conds, EXECUTED)}
        if variant == "pydantic_ai":
            groups["hook_without_client_library_spans"] = compare(conds, HOOK, CLIENT_LIBRARY)
            groups["native_denial_without_client_library_spans"] = compare(conds, NATIVE, CLIENT_LIBRARY)
        table.setdefault(variant, {})[transport] = {"conditions": conds, "fields_that_differ": groups}
        for name, pairs in groups.items():
            v = verdict.setdefault(variant, {}).setdefault(name, {"pairs": 0, "pairs_with_a_differing_field": 0,
                                                                  "pairs_without": [], "fields": set()})
            for pair, fields in pairs.items():
                v["pairs"] += 1
                v["pairs_with_a_differing_field"] += bool(fields)
                v["fields"].update(fields)
                if not fields:
                    v["pairs_without"].append(f"{transport}: {pair}")
    for variant in verdict:
        for v in verdict[variant].values():
            v["fields"] = sorted(v["fields"])
            v["tester_with_native_trace_only_can_tell"] = ("yes" if v["pairs_with_a_differing_field"] == v["pairs"]
                                                           else "no" if not v["pairs_with_a_differing_field"]
                                                           else "only in some forms")
    out = {"set": SET, "runs": len(recs), "runs_with_trace": sum(bool(r.get("native_trace")) for r in recs),
           "versions": recs[0]["versions"], "protocol": sorted({p for r in recs for p in r.get("protocol", [])}),
           "note": "fields_that_differ lists the outcome fields of the trace entry of the refused call whose value "
                   "differs between the two conditions; the refusal text is not compared",
           "verdict": verdict, "cells": table}
    path = BASE / "tables" / "native_traces.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    for variant, groups in verdict.items():
        for name, v in groups.items():
            print(variant, name, v["tester_with_native_trace_only_can_tell"], v["pairs_with_a_differing_field"], "/",
                  v["pairs"], v["fields"], v["pairs_without"])
    print(path.name, "written")


if __name__ == "__main__":
    main()
