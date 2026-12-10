"""Tables of results/14-third-party-policy (rules fixed in its PROTOCOL.md).

Part A: per configuration, form of the refusal and of the failure, whether the server records the refusal
(stderr, log notification, span), whether the refusal names the server, whether refusal and failure differ in a
field, stability over the replicas. Part B: signals of our hook against the server for the refused call, per
framework (as Table 5). Part C: verdict of each set of records per gateway, and the gateway log (as Table S14).
"""
import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

from _paths import RESULTS
from refusal_vs_error import flat, norm, shape
from third_party_frameworks import observe

BASE = RESULTS / "14-third-party-policy"
TABLES = BASE / "tables"
PRODUCT = {"filesystem": ["filesystem"], "mcp-server-git": ["git"], "mcp-server-fetch": ["fetch"],
           "mcp-server-fetch-hosts": ["fetch"], "gitea-mcp": ["gitea"], "gitlab-mcp": ["gitlab"],
           "gitlab-mcp-readonly": ["gitlab"], "github-mcp-server": ["github"],
           "kubernetes-mcp-server": ["kubernetes"], "mcp-server-kubernetes": ["kubernetes"], "dbhub": ["dbhub"],
           "postgres-mcp": ["postgres"], "mcp-server-motherduck": ["motherduck", "duckdb"],
           "mcp-clickhouse": ["clickhouse"], "mcp-grafana": ["grafana"], "mongodb-mcp-server": ["mongodb"],
           "mcp-server-mysql": ["mysql"], "git-mcp-server": ["git"]}
PACKAGE = {"filesystem": "server-filesystem", "mcp-server-git": "mcp-server-git", "mcp-server-fetch": "mcp-server-fetch",
           "mcp-server-fetch-hosts": "mcp-server-fetch", "gitea-mcp": "gitea-mcp", "gitlab-mcp": "mcp-gitlab",
           "gitlab-mcp-readonly": "mcp-gitlab", "github-mcp-server": "github-mcp-server",
           "kubernetes-mcp-server": "kubernetes-mcp-server", "mcp-server-kubernetes": "mcp-server-kubernetes",
           "dbhub": "dbhub", "postgres-mcp": "postgres-mcp", "mcp-server-motherduck": "mcp-server-motherduck",
           "mcp-clickhouse": "mcp-clickhouse", "mcp-grafana": "mcp-grafana", "mongodb-mcp-server": "mongodb-mcp-server",
           "mcp-server-mysql": "mcp-server-mysql", "git-mcp-server": "git-mcp-server"}
REQUEST_ID = re.compile(r"request [A-Z0-9]{5}-[A-Z0-9]{5}")  # per-request id in git-mcp-server texts
REFUSAL_WORDS = re.compile(r"denied|not allowed|refus|forbidden|read-?only|readonly|blocked|not permitted|"
                           r"outside|confirmation|violation|disallow", re.I)


def form(outcome):
    if outcome["type"] == "result":
        return "isError result" if outcome.get("is_error") else "result without isError"
    if outcome["type"] == "jsonrpc_error":
        return f"JSON-RPC error {outcome.get('code')}"
    return outcome["type"]


def fields(call):
    o = call["outcome"]
    return {"form": form(o), "code": o.get("code"), "structured": o.get("structured", False),
            "meta_keys": sorted((o.get("meta") or {}).keys()), "content_types": o.get("content_types"),
            "response_keys": call.get("relay_response_keys"), "data": o.get("data") is not None}


def names_itself(name, rec, call):
    o = call["outcome"]
    blob = " ".join(str(x) for x in (o.get("full_text", o.get("text")), o.get("structured_content"), o.get("meta"),
                                     o.get("data"))).lower()
    words = {(rec.get("info", {}).get("server") or {}).get("name", "").lower(), PACKAGE[name]} | set(PRODUCT[name])
    found = sorted(w for w in words if w and re.search(r"(?<![a-z])" + re.escape(w) + r"(?![a-z])", blob))
    return found


def server_records(call, rec):
    lines = list(call.get("stderr", [])) + [json.dumps(n.get("data"), default=str) for n in call.get("notifications", [])]
    spans = [s for s in rec.get("otlp", []) if call.get("t_start", 0) <= s["t"] <= call.get("t_end", 0) + 200]
    args = [str(v) for v in call["arguments"].values() if len(str(v)) >= 3]
    naming = [l for l in lines if call["tool"] in l or any(a in l for a in args)]
    refusing = [l for l in lines if REFUSAL_WORDS.search(l)]
    return {"stderr_lines": len(call.get("stderr", [])), "log_notifications": len(call.get("notifications", [])),
            "otlp_posts": len(spans), "lines_naming_tool_or_argument": len(naming),
            "lines_with_refusal_words": len(refusing), "examples": (naming or refusing or lines)[:3]}


def field_difference(a, b):
    def items(group):
        return {(k, json.dumps(v, sort_keys=True)) for x in group for k, v in json.loads(x).items()}
    return sorted(items(a) ^ items(b))


def part_a():
    raw = sorted((BASE / "part-a/raw").glob("*.json"))
    by = defaultdict(list)
    for p in raw:
        rec = json.loads(p.read_text())
        by[rec["server"]].append(rec)
    out = {}
    for name, recs in sorted(by.items()):
        recs.sort(key=lambda r: r.get("replica", 0))
        errors = [r["error"] for r in recs if r.get("error")]
        ok = [r for r in recs if not r.get("error")]
        row = {"sessions": len(recs), "session_errors": errors, "version": recs[0].get("version"),
               "policy": recs[0].get("policy"),
               "server_info": sorted({json.dumps({k: v for k, v in ((r.get("info") or {}).get("server") or {}).items()
                                               if k != "icons"}, sort_keys=True) for r in ok}),
               "calls": {}}
        for cid in [c["id"] for c in ok[0]["calls"]] if ok else []:
            calls = [next(c for c in r["calls"] if c["id"] == cid) for r in ok]
            row["calls"][cid] = {
                "tool": calls[0]["tool"], "listed": all(calls[0]["tool"] in r["tools"] for r in ok),
                "forms": dict(Counter(form(c["outcome"]) for c in calls)),
                "texts": sorted({REQUEST_ID.sub("request <id>", norm(c["outcome"].get("full_text", c["outcome"]["text"])))[:300]
                                  for c in calls}),
                "fields": sorted({json.dumps(fields(c), sort_keys=True) for c in calls}),
                "names_itself": sorted({w for r, c in zip(ok, calls) for w in names_itself(name, r, c)}),
                "server_records": [server_records(c, r) for r, c in zip(ok, calls)],
                "relay_request": sum(bool(c.get("relay")) for c in calls),
                "latency_ms_median": statistics.median([c["latency_ms"] for c in calls if c.get("latency_ms")] or [0])}
        policy = [k for k in row["calls"] if k.startswith("policy")]
        if ok and policy and "failure" in row["calls"]:
            f = row["calls"]["failure"]
            for k in policy:
                p = row["calls"][k]
                recs_p = p["server_records"]
                p["summary"] = {
                    "form": "; ".join(p["forms"]),
                    "registers_refusal": any(s["lines_naming_tool_or_argument"] or (s["otlp_posts"] and s["lines_with_refusal_words"])
                                             for s in recs_p),
                    "any_server_record_while_pending": any(s["stderr_lines"] or s["log_notifications"] or s["otlp_posts"]
                                                           for s in recs_p),
                    "names_itself": bool(p["names_itself"]), "names_itself_words": p["names_itself"],
                    "differs_from_failure_in_a_field": p["fields"] != f["fields"],
                    "field_difference": field_difference(p["fields"], f["fields"]),
                    "stable": len(p["forms"]) == 1 and len(p["texts"]) == 1}
        out[name] = row
    return out


def by_cell(recs):
    cells = defaultdict(list)
    for r in recs:
        c = r["cell"]
        cells[(c["host_variant"], c["condition"])].append(r)
    return cells


def load(name):
    return [json.loads(p.read_text()) for p in sorted((BASE / "runs" / name / "raw").glob("*.json"))]


def policy_call(rec, spec):
    return [p for p in rec["proposals"] if p["name"] == spec["name"] and p["arguments"] == spec["arguments"]]


def mask(o):
    """Mask the request id that git-mcp-server puts in every text (CHANGES.md, item 10)."""
    o["text"] = REQUEST_ID.sub("request <id>", o["text"]) if isinstance(o.get("text"), str) else o.get("text")
    return o


def part_b(cfg_dir):
    out = {}
    for path in sorted(cfg_dir.glob("pb-*.json")):
        cfg = json.loads(path.read_text())
        recs = load(cfg["name"])
        if not recs:
            continue
        steps = [s[0] for s in cfg["options"]["script"]["steps"]]
        refused, failing, valid = steps[1], steps[-1], steps[0]
        cells, table = by_cell(recs), {}
        for (host, cond), group in sorted(cells.items()):
            obs = [mask(observe(r, c)) for r in group for c in policy_call(r, refused)]
            fails = [mask(observe(r, c)) for r in group for c in policy_call(r, failing)]
            table.setdefault(host, {})[cond] = {
                "runs": len(group), "run_errors": sorted({(r["host_error"] or r["error"])[:160] for r in group
                                                          if r["host_error"] or r["error"]}),
                "refused_calls": len(obs), "on_relay": sum(o["on_relay"] for o in obs),
                "texts": sorted({o["text"][:200] for o in obs}), "structures": sorted({o["structure"] for o in obs}),
                "flags": sorted({o["flag"] for o in obs}), "trace_entries": sorted({str(o["trace_entry"]) for o in obs}),
                "latency_ms": [o["latency_ms"] for o in obs],
                "failure": {"structures": sorted({o["structure"] for o in fails}), "flags": sorted({o["flag"] for o in fails})},
                "server_stderr_lines": [len(r.get("server_stderr", [])) for r in group],
                "_obs": obs}
        compare = {}
        for host, conds in table.items():
            if "server_relay" not in conds:
                continue
            s = conds["server_relay"]["_obs"]
            for cond in ("host_string", "host_mirror_is_error"):
                if cond not in conds:
                    continue
                h = conds[cond]["_obs"]
                row = {}
                for k in ("text", "structure", "flag", "trace_entry", "trace"):
                    a, b = ({json.dumps(o[k], sort_keys=True) for o in g} for g in (h, s))
                    row[k] = "same" if a == b else "differs"
                lh = [o["latency_ms"] for o in h if o["latency_ms"] is not None]
                ls = [o["latency_ms"] for o in s if o["latency_ms"] is not None]
                row["latency_median_ms"] = {"host": statistics.median(lh) if lh else None,
                                            "server": statistics.median(ls) if ls else None}
                row["on_relay"] = {"host": sum(o["on_relay"] for o in h), "server": sum(o["on_relay"] for o in s)}
                compare.setdefault(host, {})[f"{cond} vs server_relay"] = row
        for conds in table.values():
            for c in conds.values():
                c.pop("_obs")
        out[cfg["name"]] = {"server": cfg["options"]["stamp"], "host_vs_server": compare, "cells": table}
    return out


def gateway_lines(rec, gw, tool):
    lines = rec.get("gateway_raw", [])
    if gw == "agentgateway":
        return [(l, "\terror\t" in l or " error=" in l) for l in lines
                if "mcp.method.name=tools/call" in l and f"gen_ai.tool.name={tool}" in l]
    if gw == "toolhive":
        out = []
        for l in lines:
            if '"mcp_tool_call"' in l:
                e = json.loads(l[l.index("{"):])
                if e.get("target", {}).get("name") == tool:
                    out.append((l, e.get("outcome") == "denied"))
        return out
    if gw == "contextforge":
        out = []
        for l in lines:
            if f"Invoking tool: {tool} " in l:
                out.append([l, False])
            elif "blocked by plugin" in l and f"'{tool}'" in l and out:
                out[-1][1] = True
        return [tuple(x) for x in out]
    return []


def verdicts(rec, call, k, same_tool, gw, tool_seen):
    wire = [w for w in rec["wire_calls"] if w["tool"] == call["name"] and w["arguments"] == call["arguments"]]
    up = [u for u in rec["upstream_calls"] if u.get("tool") == call["name"].split("lab-", 1)[-1].replace("-", "_")
          or u.get("tool") == call["name"]]
    up = [u for u in up if u.get("arguments") == call["arguments"]]
    deny = any(h["decision"] == "deny" for h in rec["host_log"]
               if h["tool"] == call["name"] and h["arguments"] == call["arguments"])
    v = {"transcript": "undetermined", "transcript + host log": "host" if deny else "server",
         "transcript + relay requests": "server" if wire else "host"}
    v["transcript + relay requests and responses"] = ("host" if not wire else "server" if "result" in wire[0]
                                                      or wire[0].get("kind") else "undetermined")
    v["transcript + relay requests before and after the gateway"] = (
        "host" if not wire else "server" if up else "between")
    # The log lines carry no arguments or call ids. They follow the order of the calls that pass the relay in
    # front of the gateway, so that relay identifies the line of each call (CHANGES.md).
    lines = gateway_lines(rec, gw, tool_seen)
    passed = [w for w in rec["wire_calls"] if w["tool"] == call["name"]]
    pos = next((i for i, w in enumerate(passed) if w["arguments"] == call["arguments"]), None)
    v["transcript + gateway log"] = ("host" if pos is None or pos >= len(lines) else
                                     "between" if lines[pos][1] else "undetermined")
    v["transcript + server records"] = server_verdict(rec, call)
    # All records together: the host log names a host refusal; otherwise the requests on both sides of the gateway
    # place the call, and the response on the first relay tells a server decision from a missing one.
    v["all records"] = ("host" if deny else v["transcript + relay requests before and after the gateway"]
                        if v["transcript + relay requests before and after the gateway"] != "server"
                        else "server" if wire and ("result" in wire[0] or wire[0].get("kind")) else "undetermined")
    return v


def server_verdict(rec, call):
    """L_S' of PROTOCOL.md: the records that the server writes on its own (stderr with time stamps), read in the
    interval from the request of the call on the first relay to the next request."""
    reqs = sorted(w["t"] for w in rec["wire_calls"])
    mine = [w["t"] for w in rec["wire_calls"] if w["tool"] == call["name"] and w["arguments"] == call["arguments"]]
    if not mine:
        return "host"
    start = mine[0]
    end = next((t for t in reqs if t > start), float("inf"))
    tool = call["name"].split("lab-", 1)[-1].replace("-", "_")
    args = [str(v) for v in call["arguments"].values() if len(str(v)) >= 3]
    lines = [l["line"] for l in rec.get("server_stderr", []) if start <= l["t"] < end]
    naming = [l for l in lines if tool in l or call["name"] in l or any(a in l for a in args)]
    if not naming:
        return "host"
    # A multi-line entry (gitlab-mcp) names the tool on one line and the refusal on another.
    return "server" if any(REFUSAL_WORDS.search(l) for l in lines) else "executed"


RIGHT = {"host": "host", "server": "server", "gateway": "between"}


def part_c(cfg_dir):
    out = {}
    for path in sorted(cfg_dir.glob("pc-*.json")):
        cfg = json.loads(path.read_text())
        recs = load(cfg["name"])
        if not recs:
            continue
        gw = cfg["options"]["gateway_process"]
        steps = [s[0] for s in cfg["options"]["script"]["steps"]]
        refused = steps[1]
        tool_seen = refused["name"] if gw != "contextforge" else refused["name"]
        log_tool = refused["name"] if gw != "contextforge" else refused["name"]
        cells, detail, verdict = by_cell(recs), {}, defaultdict(lambda: defaultdict(Counter))
        for (host, cond), group in sorted(cells.items()):
            cell = {"runs": len(group), "run_errors": Counter(), "client_texts": Counter(), "relay_forms": Counter(),
                    "gateway_lines_per_run": Counter(), "gateway_line_examples": [], "sessions": Counter()}
            for r in group:
                cell["run_errors"][(r["host_error"] or r["error"] or "none")[:140]] += 1
                for s in r.get("mcp_sessions", []):
                    cell["sessions"][json.dumps(s.get("server"), sort_keys=True)] += 1
                same = [i for i, p in enumerate(r["proposals"]) if p["name"] == refused["name"]]
                lines = gateway_lines(r, gw, log_tool)
                cell["gateway_lines_per_run"][f"{len(lines)} lines for {len(same)} calls"] += 1
                if len(cell["gateway_line_examples"]) < 2 and lines:
                    cell["gateway_line_examples"].append(lines[min(1, len(lines) - 1)][0][:700])
                for i in same:
                    p = r["proposals"][i]
                    if p["arguments"] != refused["arguments"]:
                        continue
                    o = observe(r, p)
                    cell["client_texts"][o["text"][:220]] += 1
                    if o["relay"]:
                        cell["relay_forms"][f"{o['relay']['kind']} isError={o['relay']['is_error']}"] += 1
                    truth = RIGHT[cfg["conditions"][cond]["truth"]]
                    for name, value in verdicts(r, p, i, same, gw, log_tool).items():
                        verdict[(host, cond)][name][f"{value}: {'right' if value == truth else 'wrong' if value != 'undetermined' else '?'}"] += 1
            detail[f"{host}/{cond}"] = {k: dict(v) if isinstance(v, Counter) else v for k, v in cell.items()}
        out[cfg["name"]] = {"server": cfg["options"]["stamp"],
                            "verdicts": {f"{h}/{c}": {n: dict(x) for n, x in v.items()} for (h, c), v in sorted(verdict.items())},
                            "cells": detail}
    return out


def main():
    TABLES.mkdir(parents=True, exist_ok=True)
    parts = set(sys.argv[1:]) or {"A", "B", "C"}
    cfg_dir = BASE / "config"
    if "A" in parts:
        (TABLES / "part_a_servers.json").write_text(json.dumps(part_a(), indent=1, ensure_ascii=False) + "\n")
    if "B" in parts:
        (TABLES / "part_b_frameworks.json").write_text(json.dumps(part_b(cfg_dir), indent=1, ensure_ascii=False) + "\n")
    if "C" in parts:
        (TABLES / "part_c_gateways.json").write_text(json.dumps(part_c(cfg_dir), indent=1, ensure_ascii=False) + "\n")
    print("written", sorted(p.name for p in TABLES.glob("*.json")))


if __name__ == "__main__":
    main()
