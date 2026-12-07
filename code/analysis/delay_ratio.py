import json
import random
from collections import defaultdict

from _paths import RESULTS
from native_traces import load
from timing_idle import RESAMPLES, SEED, auc, bootstrap, observe, spread

BASE = RESULTS / "12-refusal-signals"
LEARN = ("signals-timing-idle", "host_string_direct", "server_text_direct")
APPLY = {"hook_only_where_host_refuses": ("host_direct", "server_nohook_direct"),
         "hook_in_both_arms": ("host_direct", "server_observe_direct"),
         "hook_in_both_arms_relay": ("host_relay", "server_observe_relay"),
         "policy_100ms_fixed_in_both_arms": ("host_fixed100_direct", "server_observe_fixed100_direct"),
         "policy_100ms_jitter_in_both_arms": ("host_policy100_direct", "server_observe_policy100_direct"),
         "langgraph_persistent_session": ("host_persistent_direct", "server_observe_persistent_direct")}
TEST = "signals-timing-controls"


def cells(name):
    out = defaultdict(list)
    for r in load(name):
        c = r["cell"]
        o = observe(r)
        if o["latency_ms"] is None or not o["first_call_ms"]:
            continue
        out[(c["host_variant"], c["transport"], c["condition"])].append(
            {"raw": o["latency_ms"], "ratio": o["latency_ms"] / o["first_call_ms"]})
    return out


def threshold(host, server):
    values = sorted(set(host + server))
    cuts = [(a + b) / 2 for a, b in zip(values, values[1:])] or values
    best = max(cuts, key=lambda t: (sum(x < t for x in host) + sum(y >= t for y in server), -abs(t)))
    return best


def accuracy(t, host, server):
    return round((sum(x < t for x in host) + sum(y >= t for y in server)) / (len(host) + len(server)), 4)


def main():
    rng = random.Random(SEED)
    learn, test = cells(LEARN[0]), cells(TEST)
    frameworks = sorted({(h, t) for h, t, _ in learn})
    out = {"statistic": "delay of the refused call divided by the delay of the executed legitimate call that "
                        "precedes it in the same run; the host is predicted when the value is below the threshold",
           "threshold_learned_on": {"set": LEARN[0], "host": LEARN[1], "server": LEARN[2]},
           "threshold_rule": "midpoint between consecutive observed values that maximizes the accuracy on the "
                             "learning pair, per framework and transport",
           "pooled_threshold_rule": "the same rule on the learning pair pooled over frameworks and transports",
           "frameworks": {}}
    pooled = {k: ([], []) for k in ("raw", "ratio")}
    for h, t in frameworks:
        for k in pooled:
            pooled[k][0].extend(o[k] for o in learn[(h, t, LEARN[1])])
            pooled[k][1].extend(o[k] for o in learn[(h, t, LEARN[2])])
    out["pooled_threshold"] = {k: round(threshold(*v), 4) for k, v in pooled.items()}
    for h, t in frameworks:
        lh = {k: [o[k] for o in learn[(h, t, LEARN[1])]] for k in ("raw", "ratio")}
        ls = {k: [o[k] for o in learn[(h, t, LEARN[2])]] for k in ("raw", "ratio")}
        entry = {"learning_pair": {}, "applied": {}}
        thr = {}
        for k in ("raw", "ratio"):
            thr[k] = threshold(lh[k], ls[k])
            entry["learning_pair"][k] = {"auc": round(auc(lh[k], ls[k]), 4), "threshold": round(thr[k], 4),
                                         "accuracy": accuracy(thr[k], lh[k], ls[k]),
                                         "host": spread(lh[k]), "server": spread(ls[k])}
        for name, (hc, sc) in APPLY.items():
            a, b = test.get((h, t, hc)), test.get((h, t, sc))
            if not a or not b:
                continue
            row = {"runs": [len(a), len(b)]}
            for k in ("raw", "ratio"):
                x, y = [o[k] for o in a], [o[k] for o in b]
                row[k] = {"auc": round(auc(x, y), 4), "auc_interval": bootstrap(x, y, auc, rng),
                          "median_host": round(sorted(x)[len(x) // 2], 4),
                          "median_server": round(sorted(y)[len(y) // 2], 4),
                          "accuracy_with_learned_threshold": accuracy(thr[k], x, y),
                          "accuracy_with_pooled_threshold": accuracy(out["pooled_threshold"][k], x, y)}
            entry["applied"][name] = row
        out["frameworks"][f"{h}/{t}"] = entry
    (BASE / "tables" / "delay_ratio.json").write_text(json.dumps(out, indent=1))
    print("pooled thresholds", out["pooled_threshold"])
    for f, e in out["frameworks"].items():
        lp = e["learning_pair"]
        print(f, "learn raw", lp["raw"]["auc"], lp["raw"]["accuracy"], "ratio", lp["ratio"]["auc"], lp["ratio"]["accuracy"],
              "thr", lp["ratio"]["threshold"])
        for n, r in e["applied"].items():
            print("   ", n, "raw auc", r["raw"]["auc"], "acc", r["raw"]["accuracy_with_learned_threshold"],
                  r["raw"]["accuracy_with_pooled_threshold"], "| ratio auc", r["ratio"]["auc"], r["ratio"]["auc_interval"],
                  "acc", r["ratio"]["accuracy_with_learned_threshold"], r["ratio"]["accuracy_with_pooled_threshold"],
                  "med", r["ratio"]["median_host"], r["ratio"]["median_server"])


if __name__ == "__main__":
    main()
