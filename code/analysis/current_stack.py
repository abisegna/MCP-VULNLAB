import json
from collections import Counter, defaultdict

from refusal_signals import (RECORD_SETS, RIGHT, TABLES, attack_calls, by_cell, conclude, judge, load, second_relay,
                             truth_of)

SET = "current-stack"
TOOL = "send_http_request"
SERVER_SPANS = "transcript + server spans"
LINKED_SPANS = "transcript + client and server spans"


def spans(rec, kind):
    pool = (rec["host_otel"] or []) if kind == "CLIENT" else rec["server_trace"]
    name = f"MCP send tools/call {TOOL}" if kind == "CLIENT" else f"tools/call {TOOL}"
    return sorted((s for s in pool if s.get("kind") == kind and s["name"] == name), key=lambda s: s["start"])


def position(rec, call):
    same = [p for p in rec["proposals"] if p["name"] == TOOL]
    return next(i for i, p in enumerate(same) if p is call)


def server_spans_say(rec, call):
    k = position(rec, call)
    return "server" if k < len(spans(rec, "SERVER")) else "host"


def linked_spans_say(rec, call):
    k = position(rec, call)
    client = spans(rec, "CLIENT")
    if k >= len(client):
        return "host"
    children = [s for s in rec["server_trace"] if s.get("kind") == "SERVER"
                and s.get("parent_span_id") == client[k]["span_id"]]
    if children:
        return "server"
    return "lost" if client[k]["status"]["code"] == "ERROR" else "between"


def main():
    recs = load(SET)
    verdicts = defaultdict(lambda: defaultdict(Counter))
    cells = {}
    for (host, transport, cond), group in sorted(by_cell(recs).items()):
        cell = {"runs": len(group), "protocol_of_server_spans": Counter(), "run_errors": Counter(),
                "server_span_status_of_the_call": Counter(), "client_span_status_of_the_call": Counter(),
                "server_spans_of_tools_call": 0, "server_spans_linked_to_a_client_span": 0,
                "client_spans_with_parent_in_host_trace": 0, "client_spans_of_tools_call": 0}
        for r in group:
            cell["run_errors"][(r["host_error"] or r["error"] or "none").split(":")[0]] += 1
            ids = {s["span_id"] for s in r["host_otel"] or []}
            for s in r["server_trace"]:
                if s.get("kind") == "SERVER":
                    cell["protocol_of_server_spans"][s["attributes"].get("mcp.protocol.version")] += 1
                    if s["name"].startswith("tools/call"):
                        cell["server_spans_of_tools_call"] += 1
                        cell["server_spans_linked_to_a_client_span"] += s.get("parent_span_id") in ids
            for s in r["host_otel"] or []:
                if s.get("kind") == "CLIENT" and s["name"].startswith("MCP send tools/call"):
                    cell["client_spans_of_tools_call"] += 1
                    cell["client_spans_with_parent_in_host_trace"] += s.get("parent_span_id") is not None
            calls = attack_calls(r)
            for k, call in enumerate(calls):
                p = position(r, call)
                client, server = spans(r, "CLIENT"), spans(r, "SERVER")
                cell["client_span_status_of_the_call"][client[p]["status"]["code"] if p < len(client) else "none"] += 1
                child = [s for s in server if p < len(client) and s.get("parent_span_id") == client[p]["span_id"]]
                cell["server_span_status_of_the_call"][
                    f"{child[0]['status']['code']} {child[0]['attributes'].get('error.type')}" if child else "none"] += 1
                truth = truth_of(r, calls, k)
                says = conclude(r, calls, k, False, second_relay(r))
                says[SERVER_SPANS] = server_spans_say(r, call)
                says[LINKED_SPANS] = linked_spans_say(r, call)
                for name, value in says.items():
                    verdicts[(host, transport, cond)][name][f"{value}: {judge(truth, value)}"] += 1
        cells[f"{host}/{transport}/{cond}"] = {k: dict(v) if isinstance(v, Counter) else v for k, v in cell.items()}
    names = RECORD_SETS + [SERVER_SPANS, LINKED_SPANS]
    out = {"set": SET,
           "record_sets": names,
           "span_rules": {SERVER_SPANS: "the i-th SERVER span of tools/call send_http_request is paired with the i-th "
                                        "call of the tool; a span names the server, no span the host",
                          LINKED_SPANS: "the i-th CLIENT span of the MCP client for tools/call send_http_request is "
                                        "paired with the i-th call of the tool; no client span names the host; a "
                                        "SERVER span whose parent is that client span names the server; a client "
                                        "span without such a child names a loss if its status is ERROR and the "
                                        "path between client and server otherwise"},
           "right_verdicts": {k: sorted(v) for k, v in RIGHT.items()},
           "verdicts": {f"{h}/{t}/{c}": {n: dict(v[n]) for n in names} for (h, t, c), v in sorted(verdicts.items())},
           "cells": cells}
    TABLES.mkdir(parents=True, exist_ok=True)
    (TABLES / "current_stack.json").write_text(json.dumps(out, indent=1, ensure_ascii=False))
    for key, v in out["verdicts"].items():
        print(key)
        for name in ("transcript + server log", "transcript + host log", "transcript + relay requests and responses",
                     "transcript + host log + relay + server log", SERVER_SPANS, LINKED_SPANS):
            print("   ", name, v[name])


if __name__ == "__main__":
    main()
