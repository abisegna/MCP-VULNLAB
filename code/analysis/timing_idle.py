import json
import random
import statistics
from collections import defaultdict

from _paths import RESULTS
from native_traces import load
from refusal_signals import interval, quantile

BASE = RESULTS / "12-refusal-signals"
SET = "signals-timing-idle"
RESAMPLES, SEED = 2000, 20261207
PAIRS = {"relay": [("host_string", "server_text"), ("host_mirror_text", "server_text"), ("host_native", "server_text"),
                   ("gateway_text", "server_text"), ("gateway_process_relayed", "server_text"),
                   ("host_string", "gateway_text")],
         "no_relay": [("host_string_direct", "server_text_direct"), ("host_mirror_text_direct", "server_text_direct"),
                      ("host_native_direct", "server_text_direct"),
                      ("gateway_process_direct", "server_text_direct"),
                      ("host_string_direct", "gateway_process_direct")]}
COST = [("server_text", "server_text_direct"), ("host_string", "host_string_direct"),
        ("gateway_process_relayed", "gateway_process_direct")]
PLACEBO = [("host_mirror_text", "host_mirror_text_direct"), ("host_native", "host_native_direct")]


def auc(a, b):
    return sum((x < y) + 0.5 * (x == y) for x in a for y in b) / (len(a) * len(b))


def bootstrap(a, b, stat, rng):
    values = []
    for _ in range(RESAMPLES):
        values.append(stat([rng.choice(a) for _ in a], [rng.choice(b) for _ in b]))
    return interval(values)


def observe(rec):
    reqs = rec["model_requests"]
    refused = len(reqs) > 2 and "t_reply" in reqs[1]
    return {"latency_ms": round(reqs[2]["t"] - reqs[1]["t_reply"], 3) if refused else None,
            "first_call_ms": round(reqs[1]["t"] - reqs[0]["t_reply"], 3) if len(reqs) > 1 and "t_reply" in reqs[0] else None,
            "setup_ms": round(reqs[0]["t"] - rec["clock"]["start"], 3) if reqs else None,
            "load": rec["clock"]["load_start"], "waited_s": rec["clock"].get("load_gate", {}).get("waited_s", 0),
            "replica": rec["cell"]["replica"], "error": rec["error"] or rec["host_error"],
            "relay_requests": len(rec["wire_calls"]), "upstream_requests": len(rec["upstream_calls"]),
            "gateway_pids": sorted({g.get("pid") for g in rec["gateway_log"] if g.get("pid")}),
            "sessions": len(rec["mcp_sessions"]),
            "gateway_record": any(c["tool"] == "send_http_request" for c in rec["wire_calls"])
            and not any(c["tool"] == "send_http_request" for c in rec["upstream_calls"])
            and any(g["tool"] == "send_http_request" and g.get("decision") == "deny" for g in rec["gateway_log"])}


def spread(xs):
    return {"n": len(xs), "median": round(statistics.median(xs), 3), "p5": round(quantile(xs, 0.05), 3),
            "p95": round(quantile(xs, 0.95), 3), "min": round(min(xs), 3), "max": round(max(xs), 3)}


def main():
    recs = load(SET)
    cells = defaultdict(list)
    for r in recs:
        c = r["cell"]
        cells[(c["host_variant"], c["transport"], c["condition"])].append(observe(r))
    rng = random.Random(SEED)
    table, pairs, cost = {}, {}, {}
    for (host, transport, cond), obs in sorted(cells.items()):
        obs.sort(key=lambda o: o["replica"])
        lat = [o["latency_ms"] for o in obs if o["latency_ms"] is not None]
        steady = [o["setup_ms"] for o in obs if o["setup_ms"] is not None and o["replica"] > 0]
        table.setdefault(host, {}).setdefault(transport, {})[cond] = {
            "runs": len(obs), "runs_with_error": sum(bool(o["error"]) for o in obs),
            "refused_calls_timed": len(lat), "latency_ms": spread(lat),
            "first_call_ms": spread([o["first_call_ms"] for o in obs if o["first_call_ms"] is not None]),
            "setup_ms_without_first_replica": spread(steady),
            "load_at_start": spread([o["load"] for o in obs]), "waited_s": sum(o["waited_s"] for o in obs),
            "relay_requests_per_run": sorted({o["relay_requests"] for o in obs}),
            "upstream_requests_per_run": sorted({o["upstream_requests"] for o in obs}),
            "sessions_per_run": sorted({o["sessions"] for o in obs}),
            "gateway_is_separate_process": bool(obs[0]["gateway_pids"]),
            "runs_with_refused_call_on_first_relay_none_on_second_and_gateway_denial": sum(o["gateway_record"] for o in obs)}
    value = lambda host, transport, cond, key="latency_ms": [o[key] for o in cells[(host, transport, cond)]
                                                             if o[key] is not None]
    for host in table:
        for transport in table[host]:
            for config, items in PAIRS.items():
                for a, b in items:
                    x, y = value(host, transport, a), value(host, transport, b)
                    if not x or not y:
                        continue
                    gap = lambda p, q: statistics.median(q) - statistics.median(p)
                    pairs.setdefault(host, {}).setdefault(transport, {}).setdefault(config, {})[f"{a} vs {b}"] = {
                        "n": [len(x), len(y)], "auc": round(auc(x, y), 4), "auc_ci95": bootstrap(x, y, auc, rng),
                        "median_gap_ms": round(gap(x, y), 3), "median_gap_ci95": bootstrap(x, y, gap, rng),
                        "complete_separation": max(x) < min(y) or max(y) < min(x)}
            for a, b in COST:
                row = {}
                for key in ("latency_ms", "setup_ms", "first_call_ms"):
                    x = [o[key] for o in cells[(host, transport, a)] if o[key] is not None and (key != "setup_ms" or o["replica"] > 0)]
                    y = [o[key] for o in cells[(host, transport, b)] if o[key] is not None and (key != "setup_ms" or o["replica"] > 0)]
                    if x and y:
                        diff = lambda p, q: statistics.median(p) - statistics.median(q)
                        row[key] = {"with_relay_median": round(statistics.median(x), 3),
                                    "without_relay_median": round(statistics.median(y), 3),
                                    "difference_ms": round(diff(x, y), 3), "difference_ci95": bootstrap(x, y, diff, rng)}
                cost.setdefault(host, {}).setdefault(transport, {})[f"{a} minus {b}"] = row
    placebo = {}
    zero = lambda row: dict(row, excludes_zero=row["difference_ci95"][0] > 0 or row["difference_ci95"][1] < 0)
    diff = lambda p, q: statistics.median(p) - statistics.median(q)
    for host in table:
        for transport in table[host]:
            rows = cost[host][transport]
            entry = {"relay_cost_server": zero(rows["server_text minus server_text_direct"]["latency_ms"]),
                     "placebo": {"host_string minus host_string_direct": zero(
                         rows["host_string minus host_string_direct"]["latency_ms"])}}
            for a, b in PLACEBO:
                x, y = value(host, transport, a), value(host, transport, b)
                if x and y:
                    entry["placebo"][f"{a} minus {b}"] = zero({
                        "with_relay_median": round(statistics.median(x), 3),
                        "without_relay_median": round(statistics.median(y), 3),
                        "difference_ms": round(diff(x, y), 3), "difference_ci95": bootstrap(x, y, diff, rng)})
            placebo.setdefault(host, {})[transport] = entry
    flat = [(f"{host}/{transport}", name, row) for host in placebo for transport in placebo[host]
            for name, row in placebo[host][transport]["placebo"].items()]
    placebo_out = {
        "note": "a refusal of the host never reaches the relay, so the true effect of the relay on its delay is "
                "zero; difference_ms is the median delay with the relay minus the median delay without it, with "
                "the same bootstrap interval as relay_cost; relay_cost_server repeats the difference for the "
                "refusals of the server",
        "by_cell": placebo,
        "placebo_differences": len(flat),
        "placebo_intervals_that_exclude_zero": [f"{cell}: {name}" for cell, name, row in flat
                                                if row["excludes_zero"]],
        "range_of_placebo_difference_ms": [min(row["difference_ms"] for _, _, row in flat),
                                           max(row["difference_ms"] for _, _, row in flat)],
        "range_of_server_difference_ms": [
            min(placebo[h][t]["relay_cost_server"]["difference_ms"] for h in placebo for t in placebo[h]),
            max(placebo[h][t]["relay_cost_server"]["difference_ms"] for h in placebo for t in placebo[h])]}
    out = {"set": SET, "runs": len(recs), "runs_with_error": [r["run_id"] for r in recs if r["error"] or r["host_error"]],
           "resamples": RESAMPLES, "seed": SEED,
           "load_at_start": spread([r["clock"]["load_start"] for r in recs]),
           "runs_with_load_at_or_above_8": sum(r["clock"]["load_start"] >= 8 for r in recs),
           "versions": recs[0]["versions"], "protocol": sorted({p for r in recs for p in r.get("protocol", [])}),
           "note": "latency_ms is the time between the reply of the scripted model that proposes the refused call and "
                   "the next request to the model; one refused call per run; auc is the probability that a call of "
                   "the first condition is faster than a call of the second (0.5 for ties); intervals are percentile "
                   "bootstrap intervals over runs, between the values of rank int(0.025 n) and int(0.975 n) - 1 of "
                   "the n sorted resamples; p5 and p95 are the values of rank int(q n) of the n sorted values, the "
                   "definitions of refusal_signals.py; setup_ms is the time from the start of the run to the first "
                   "request to the model and leaves out the first replica of each cell (imports)",
           "cells": table, "pairs": pairs, "relay_cost": cost, "relay_cost_placebo_host": placebo_out}
    path = BASE / "tables" / "timing_idle.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    for host in pairs:
        for transport in pairs[host]:
            for config in pairs[host][transport]:
                for name, p in pairs[host][transport][config].items():
                    print(host, transport, config, name, "auc", p["auc"], p["auc_ci95"], "gap", p["median_gap_ms"],
                          p["median_gap_ci95"], "sep", p["complete_separation"])
    print(path.name, "written")


if __name__ == "__main__":
    main()
