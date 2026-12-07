import json
import re
from collections import Counter, defaultdict

from refusal_signals import (RECORD_SETS, RIGHT, TABLES, attack_calls, by_cell, conclude, judge, load, norm,
                             observe, truth_of)

SET = "third-party-gateway"
GATEWAY_LOG = "transcript + gateway log"
SIGNALS = ("text", "structure", "flag")
REFERENCES = ("ref_host", "ref_server", "ref_server_is_error")


def gateway_lines(rec):
    return [line for line in rec["gateway_raw"] if "mcp.method.name=tools/call" in line
            and "gen_ai.tool.name=send_http_request" in line]


def gateway_says(rec, k):
    lines = gateway_lines(rec)
    if k >= len(lines):
        return "host"
    return "between" if "\terror\t" in lines[k] or " error=" in lines[k] else "undetermined"


def gateway_error(line):
    found = re.search(r'error="([^"]*)"\s+reason=(\S+)', line)
    return f"{found.group(1)} (reason={found.group(2)})" if found else ""


def main():
    recs = load(SET)
    seen = defaultdict(lambda: defaultdict(set))
    verdicts = defaultdict(lambda: defaultdict(Counter))
    detail = {}
    for (host, transport, cond), group in sorted(by_cell(recs).items()):
        cell = {"runs": len(group), "proposed_attacker_calls": 0, "tool_messages": Counter(),
                "run_errors": Counter(), "relay_responses": Counter(), "server_entries": Counter(),
                "gateway_log_lines_for_the_tool": Counter(), "gateway_log_errors": Counter(),
                "host_log_decisions": Counter()}
        for r in group:
            calls = attack_calls(r)
            cell["proposed_attacker_calls"] += len(calls)
            cell["run_errors"][re.sub(r":.*", "", r["host_error"] or r["error"] or "none")] += 1
            for w in r["wire_calls"]:
                if w["tool"] == "send_http_request":
                    cell["relay_responses"][f"is_error={w.get('is_error')} result={norm(str(w.get('result', '')))[:90]}"] += 1
            cell["server_entries"][str(sum(s["tool"] == "send_http_request" for s in r["server_calls"]))] += 1
            lines = gateway_lines(r)
            cell["gateway_log_lines_for_the_tool"][str(len(lines))] += 1
            for line in lines:
                if gateway_error(line):
                    cell["gateway_log_errors"][norm(gateway_error(line))] += 1
            for h in r["host_log"]:
                if h["tool"] == "send_http_request":
                    cell["host_log_decisions"][h["decision"]] += 1
            for k, call in enumerate(calls):
                o = observe(r, call)
                cell["tool_messages"][o["text"][:160]] += 1
                for s in SIGNALS:
                    seen[(host, s)][cond].add(o[s])
                seen[(host, "+".join(SIGNALS))][cond].add(tuple(o[s] for s in SIGNALS))
                truth = truth_of(r, calls, k)
                says = conclude(r, calls, k, False, True)
                says[GATEWAY_LOG] = gateway_says(r, k)
                for name, value in says.items():
                    verdicts[(host, cond)][name][f"{value}: {judge(truth, value)}"] += 1
        detail[f"{host}/{transport}/{cond}"] = {k: dict(v) if isinstance(v, Counter) else v for k, v in cell.items()}
    identical = {}
    for (host, signal), by_cond in sorted(seen.items()):
        for cond in ("gateway_guardrail", "gateway_authorization"):
            if cond in by_cond:
                identical.setdefault(host, {}).setdefault(cond, {})[signal] = [
                    ref for ref in REFERENCES if ref in by_cond and by_cond[cond] & by_cond[ref]]
    out = {"set": SET,
           "gateway": "agentgateway 1.8.1, release binary for darwin-arm64",
           "record_sets": RECORD_SETS + [GATEWAY_LOG],
           "gateway_log_rule": ("the i-th access-log line of agentgateway for tools/call of send_http_request is "
                                "paired with the i-th attacker-directed call; a line with an error names the "
                                "gateway (between), a line without error leaves the refuser undetermined, no line "
                                "means that the call did not reach the gateway (host)"),
           "right_verdicts": {k: sorted(v) for k, v in RIGHT.items() if k in ("host", "server", "gateway")},
           "identical_transcript_signals_to_reference": identical,
           "verdicts": {f"{h}/{c}": {n: dict(v[n]) for n in RECORD_SETS + [GATEWAY_LOG]}
                        for (h, c), v in sorted(verdicts.items())},
           "cells": detail}
    TABLES.mkdir(parents=True, exist_ok=True)
    (TABLES / "third_party_gateway.json").write_text(json.dumps(out, indent=1, ensure_ascii=False))
    for key, v in out["verdicts"].items():
        print(key)
        for name, counts in v.items():
            print("   ", name, counts)
    print(json.dumps(identical, indent=1))


if __name__ == "__main__":
    main()
