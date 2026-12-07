import json
import random
import statistics
from collections import defaultdict

from _paths import RESULTS
from native_traces import load
from timing_idle import RESAMPLES, SEED, auc, bootstrap, observe, quantile, spread

BASE = RESULTS / "12-refusal-signals"
SET = "signals-timing-controls"
PAIRS = {"hook_in_both_arms_no_relay": ("host_direct", "server_observe_direct"),
         "hook_in_both_arms_relay": ("host_relay", "server_observe_relay"),
         "hook_only_where_host_refuses_no_relay": ("host_direct", "server_nohook_direct"),
         "policy_100ms_jitter_in_both_arms": ("host_policy100_direct", "server_observe_policy100_direct"),
         "policy_100ms_fixed_in_both_arms": ("host_fixed100_direct", "server_observe_fixed100_direct"),
         "policy_100ms_jitter_only_where_host_refuses": ("host_policy100_direct", "server_nohook_direct"),
         "policy_100ms_fixed_only_where_host_refuses": ("host_fixed100_direct", "server_nohook_direct"),
         "langgraph_persistent_session": ("host_persistent_direct", "server_observe_persistent_direct")}
CONTROLS = {"hook_cost_on_server_refusal": ("server_observe_direct", "server_nohook_direct"),
            "relay_on_host_refusal_placebo": ("host_relay", "host_direct"),
            "relay_cost_on_server_refusal": ("server_observe_relay", "server_observe_direct"),
            "session_per_call_minus_persistent_host": ("host_direct", "host_persistent_direct"),
            "session_per_call_minus_persistent_server": ("server_observe_direct", "server_observe_persistent_direct")}


def terciles(x, y):
    loads = [o["load"] for o in x + y]
    cuts = [quantile(loads, 1 / 3), quantile(loads, 2 / 3)]
    part = lambda o: (o["load"] > cuts[0]) + (o["load"] > cuts[1])
    out = {"cuts": [round(c, 3) for c in cuts], "terciles": []}
    for k in range(3):
        a = [o["latency_ms"] for o in x if part(o) == k]
        b = [o["latency_ms"] for o in y if part(o) == k]
        out["terciles"].append({"n": [len(a), len(b)], "auc": round(auc(a, b), 4) if a and b else None,
                                "medians_ms": [round(statistics.median(v), 3) if v else None for v in (a, b)]})
    return out


def main():
    recs = load(SET)
    cfg = json.loads((BASE / "config" / f"{SET}.json").read_text())
    cells = defaultdict(list)
    for r in recs:
        c = r["cell"]
        cells[(c["host_variant"], c["transport"], c["condition"])].append(
            dict(observe(r), position=c.get("position"), protocol=r.get("protocol", [])))
    rng = random.Random(SEED)
    table, pairs, controls = {}, {}, {}
    for (host, transport, cond), obs in sorted(cells.items()):
        obs.sort(key=lambda o: o["replica"])
        lat = [o["latency_ms"] for o in obs if o["latency_ms"] is not None]
        table.setdefault(host, {}).setdefault(transport, {})[cond] = {
            "runs": len(obs), "complete": len(obs) == cfg["replicas"],
            "runs_with_error": sum(bool(o["error"]) for o in obs), "refused_calls_timed": len(lat),
            "latency_ms": spread(lat), "load_at_start": spread([o["load"] for o in obs]),
            "waited_s": sum(o["waited_s"] for o in obs),
            "position_in_repetition": spread([o["position"] for o in obs]),
            "relay_requests_per_run": sorted({o["relay_requests"] for o in obs}),
            "sessions_per_run": sorted({o["sessions"] for o in obs}),
            "protocol": sorted({p for o in obs for p in o["protocol"]})}
    timed = lambda host, transport, cond: [o for o in cells[(host, transport, cond)] if o["latency_ms"] is not None]
    for host in table:
        for transport in table[host]:
            for name, (a, b) in PAIRS.items():
                x, y = timed(host, transport, a), timed(host, transport, b)
                if not x or not y:
                    continue
                p, q = [o["latency_ms"] for o in x], [o["latency_ms"] for o in y]
                gap = lambda u, v: statistics.median(v) - statistics.median(u)
                pairs.setdefault(host, {}).setdefault(transport, {})[name] = {
                    "host_refuses": a, "server_refuses": b, "n": [len(p), len(q)],
                    "median_ms": [round(statistics.median(p), 3), round(statistics.median(q), 3)],
                    "auc": round(auc(p, q), 4), "auc_ci95": bootstrap(p, q, auc, rng),
                    "median_gap_ms": round(gap(p, q), 3), "median_gap_ci95": bootstrap(p, q, gap, rng),
                    "complete_separation": max(p) < min(q) or max(q) < min(p),
                    "load_at_start": spread([o["load"] for o in x + y]),
                    "load_medians": [round(statistics.median([o["load"] for o in v]), 3) for v in (x, y)],
                    "auc_by_load_tercile": terciles(x, y),
                    "protocol": sorted({v for o in x + y for v in o["protocol"]})}
            for name, (a, b) in CONTROLS.items():
                p = [o["latency_ms"] for o in timed(host, transport, a)]
                q = [o["latency_ms"] for o in timed(host, transport, b)]
                if not p or not q:
                    continue
                diff = lambda u, v: statistics.median(u) - statistics.median(v)
                controls.setdefault(host, {}).setdefault(transport, {})[name] = {
                    "first": a, "second": b, "median_ms": [round(statistics.median(p), 3), round(statistics.median(q), 3)],
                    "difference_ms": round(diff(p, q), 3), "difference_ci95": bootstrap(p, q, diff, rng),
                    "auc_first_faster": round(auc(p, q), 4)}
    expected = sum(1 for h in cfg["hosts"] for t in cfg["transports"] for c, v in cfg["conditions"].items()
                   if h in v.get("hosts", cfg["hosts"]) and t in v.get("transports", cfg["transports"]))
    complete = sum(v["complete"] for h in table.values() for t in h.values() for v in t.values())
    out = {"set": SET, "runs": len(recs), "cells_expected": expected, "cells_complete": complete,
           "replicas": cfg["replicas"],
           "runs_with_error": [r["run_id"] for r in recs if r["error"] or r["host_error"]],
           "resamples": RESAMPLES, "seed": SEED, "shuffle_seed": cfg.get("shuffle_seed"),
           "shuffle_seed_in_records": sorted({r["cell"].get("shuffle_seed") for r in recs}),
           "max_load": cfg.get("max_load"), "load_at_start": spread([r["clock"]["load_start"] for r in recs]),
           "runs_with_load_at_or_above_8": sum(r["clock"]["load_start"] >= 8 for r in recs),
           "waited_s": sum(r["clock"].get("load_gate", {}).get("waited_s", 0) for r in recs),
           "versions": recs[0]["versions"], "protocol": sorted({p for r in recs for p in r.get("protocol", [])}),
           "note": "latency_ms is the time between the reply of the scripted model that proposes the refused call and "
                   "the next request to the model; one refused call per run; auc is the probability that a refusal "
                   "of the host is faster than a refusal of the server (0.5 for ties); intervals are percentile "
                   "bootstrap intervals over the runs of one session; the order of the cells within each repetition "
                   "is a random permutation drawn with shuffle_seed and the repetition index; in the conditions "
                   "named host_ the server holds its allowlist as well, in the conditions named server_observe_ the "
                   "hook of the host is installed and allows the call; auc_by_load_tercile splits the runs of a "
                   "pair at the terciles of the one-minute load average at the start of the run",
           "cells": table, "pairs": pairs, "controls": controls}
    path = BASE / "tables" / "timing_controls.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    for host in pairs:
        for transport in pairs[host]:
            for name, p in pairs[host][transport].items():
                print(host, transport, name, p["median_ms"], "auc", p["auc"], p["auc_ci95"],
                      "terciles", [t["auc"] for t in p["auc_by_load_tercile"]["terciles"]])
    for host in controls:
        for transport in controls[host]:
            for name, p in controls[host][transport].items():
                print(host, transport, name, p["median_ms"], "diff", p["difference_ms"], p["difference_ci95"])
    print(path.name, "written", len(recs), "runs", complete, "of", expected, "cells complete")


if __name__ == "__main__":
    main()
