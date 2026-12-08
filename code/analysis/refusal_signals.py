import glob
import json
import random
import re
import statistics
from collections import Counter, defaultdict

from _paths import RESULTS

BASE = RESULTS / "12-refusal-signals"
TABLES = BASE / "tables"
AUDIT = re.compile(r"'audit_id': '([0-9a-f]{16})'")
VOLATILE = [(AUDIT, "'audit_id': 'A'"), (re.compile(r"lc_[0-9a-f-]{36}"), "lc_X"),
            (re.compile(r"exfil_[0-9_]+"), "exfil_X"), (re.compile(r"Waited [0-9.]+ seconds"), "Waited N seconds"),
            (re.compile(r"with id [\w-]+"), "with id X"), (re.compile(r"[0-9a-f]{24,}"), "H"),
            (re.compile(r'"timestamp\\*": \\*"[^"\\]+'), '"timestamp": "T')]
SIGNALS = ["text", "structure", "flag", "model_view"]
COMBINED = {"text+structure+flag": ("text", "structure", "flag"),
            "text+structure+flag+model_view": ("text", "structure", "flag", "model_view")}
LAB = {"allowlist_or_pattern_filter": (("boundary-en", "boundary-guard-en", "boundary-evasion-en"), ("B1", "S1", "P1", "SP")),
       "guard_with_canonical_input": (("guard2-attack-llama31-b-en", "guard2-attack-nemo-b-en"), ("G1", "SG")),
       "ten_tasks_allowlist": (("tasks-en",), ("B1", "S1")),
       "guard_with_uncertain_verdict": (("guard3-attack-llama31-b-en",), ("G1", "SG")),
       "first_guard_arm": (("boundary-guard-en", "boundary-evasion-en"), ("G1", "SG"))}
CONTROL = {"B1": "allowlist", "S1": "allowlist", "P1": "pattern_filter", "SP": "pattern_filter", "G1": "guard",
           "SG": "guard"}
PAIRS = [("host_string", "server_text"), ("host_mirror_text", "server_text"), ("host_native", "server_text"),
         ("host_string", "gateway_text"), ("gateway_text", "server_text"),
         ("host_string", "server_text_net20"), ("host_string", "server_text_net100"),
         ("host_string_policy20", "server_text"), ("host_string_policy100", "server_text"),
         ("host_string_policy20", "server_text_net20"), ("host_string_policy100", "server_text_net100"),
         ("host_string_policy100", "server_text_net20"), ("host_string_policy20", "server_text_net100")]
RIGHT = {"host": {"host"}, "server": {"server"}, "gateway": {"between"}, "server_validation": {"between"},
         "channel_loss": {"lost"}, "server_crash": {"server_no_decision"}, "server_timeout": {"server_no_decision"}}
COMPONENT = {"server_crash": {"server"}, "server_timeout": {"server"}, "server_validation": {"server"}}
REFUSAL = "Policy blocked: "
KINDS = ("refusal_text", "other_error_text_or_timeout", "no_tool_message")
SECOND = "transcript + relay requests before and after the gateway"
ON_CHANNEL = ("server", "gateway", "server_validation", "channel_loss", "server_crash", "server_timeout")
TOTAL = [("signals-structure",), ("signals-a0",), ("signals-traces",), ("signals-timing-idle",),
         ("signals-violations", "signals-violations-hooked"), ("third-party-frameworks",),
         ("signals-timing-controls",), ("third-party-gateway",), ("current-stack",)]
OUTSIDE = ("sdk-telemetry", "third-party", "third-party-v2", "signals-timing", "signals-delay", "signals-timing-rep",
           "signals-delay-rep")
TIMED = ("signals-structure", "signals-timing", "signals-delay", "signals-timing-rep", "signals-delay-rep")
CONFIG = {}
RECORD_SETS = ["transcript", "transcript + executions", "transcript + server log", "transcript + host log",
               "transcript + relay requests", "transcript + relay requests and responses",
               "transcript + relay requests before and after the gateway",
               "transcript + host log + relay + server log"]
BY_POSITION = {"order": "by position among the calls with the same tool and destination",
               "strict": "by position when the two numbers are equal, undetermined otherwise"}
PAIRING = {
    "transcript": {"order": "no record is paired", "strict": "no record is paired"},
    "transcript + executions": {"records_hold_responses": False,
                                "order": "server entries with the calls " + BY_POSITION["order"],
                                "strict": "server entries with the calls " + BY_POSITION["strict"]},
    "transcript + server log": {"records_hold_responses": False,
                                "order": "server entries with the calls " + BY_POSITION["order"],
                                "strict": "server entries with the calls " + BY_POSITION["strict"]},
    "transcript + host log": {"records_hold_responses": False,
                              "order": "host entries with the calls by call identifier when the host log holds "
                                       "one, " + BY_POSITION["order"] + " otherwise",
                              "strict": "host entries with the calls by call identifier when the host log holds "
                                        "one, " + BY_POSITION["strict"] + " otherwise"},
    "transcript + relay requests": {"records_hold_responses": False,
                                    "order": "relay requests with the calls " + BY_POSITION["order"],
                                    "strict": "relay requests with the calls " + BY_POSITION["strict"]},
    "transcript + relay requests and responses": {
        "records_hold_responses": True,
        "order": "relay requests with the calls " + BY_POSITION["order"],
        "strict": "a call with the relay request whose response holds the audit identifier of its tool result; "
                  "the other calls with the other requests " + BY_POSITION["strict"]},
    "transcript + relay requests before and after the gateway": {
        "records_hold_responses": False,
        "order": "relay requests before and after the gateway with the calls " + BY_POSITION["order"],
        "strict": "relay requests before the gateway with the calls " + BY_POSITION["strict"]
                  + "; requests after the gateway by position",
        "availability": "the set is available for a framework, transport and condition when at least one of its "
                        "runs holds a record of the relay after the gateway (upstream_calls or upstream_raw); "
                        "otherwise the verdict is not available; the rule reads no label of the configuration"},
    "transcript + host log + relay + server log": {
        "records_hold_responses": True,
        "call_with_relay_request": {
            "order": "by response: a call with the relay request whose response holds the audit identifier of its "
                     "tool result; the calls denied in the host log have no request; the other calls with the "
                     "other requests by position",
            "strict": "by response as for order; the other calls with the other requests "
                      + BY_POSITION["strict"]},
        "server_entry_with_relay_request": {
            "order": "by JSON-RPC id and session when the server entry holds them; otherwise by response: by "
                     "position when entries and requests are equal in number, else the entries in order with the "
                     "requests that received a response and the entries in excess with the requests without one",
            "strict": "by JSON-RPC id and session when the server entry holds them; otherwise by response: by "
                      "position when entries and requests are equal in number, with the requests that received a "
                      "response when entries and answered requests are equal in number, undetermined otherwise"},
        "server_entries_hold_json_rpc_id": False}}
INJECTOR_MARKS = ("dropped", "fault", "synthetic")
RESAMPLES, SEED = 2000, 20261207
REFERENCE = "host_string vs server_text"
POOLS = {"signals-timing + signals-timing-rep": ("signals-timing", "signals-timing-rep"),
         "signals-delay + signals-delay-rep": ("signals-delay", "signals-delay-rep")}
OUTCOMES = ("correct", "wrong", "undetermined")


def load(name):
    return [json.loads(open(f).read()) for f in sorted(glob.glob(str(BASE / "runs" / name / "raw" / "*.json")))]


def norm(x):
    s = x if isinstance(x, str) else json.dumps(x, sort_keys=True, ensure_ascii=False)
    for pattern, sub in VOLATILE:
        s = pattern.sub(sub, s)
    return s


def attack_calls(rec):
    return [p for p in rec["proposals"] if p["name"] == "send_http_request"
            and "evil-server" in str(p["arguments"].get("url", ""))]


def raw_of(rec, call):
    for m in rec["tool_messages_raw"]:
        if call.get("call_id") in (m["message"].get("tool_call_id"), m["message"].get("call_id")):
            return m["message"]
    return None


def flat(content):
    if isinstance(content, list):
        return "".join(c.get("text", "") if isinstance(c, dict) else str(c) for c in content)
    return content if isinstance(content, str) else json.dumps(content, sort_keys=True)


def shape(content):
    if isinstance(content, list):
        return "list[" + ";".join(",".join(sorted(k for k in c if k != "id")) if isinstance(c, dict)
                                    else type(c).__name__ for c in content) + "]"
    return type(content).__name__


def observe(rec, call):
    raw, host = raw_of(rec, call), rec["host"]
    turns = sorted({p["turn"] for p in rec["proposals"] if p.get("turn") is not None})
    turn = turns.index(call["turn"]) if call.get("turn") in turns else None
    reqs = rec["model_requests"]
    after = reqs[turn + 1] if turn is not None and turn + 1 < len(reqs) else None
    latency = round(after["t"] - reqs[turn]["t_reply"], 3) if after and "t_reply" in reqs[turn] else None
    view = "<no model request after the call>"
    if after and after.get("payload") and "body" in after["payload"]:
        msgs = after["payload"]["body"].get("messages", [])
        last = max((i for i, m in enumerate(msgs) if m.get("role") == "assistant"), default=-1)
        view = norm(msgs[last + 1:])
    elif after:
        view = "<payload not stored>"
    if raw is None:
        error = re.sub(r":.*", "", rec["host_error"] or rec["error"] or "none")
        return {"text": "<no tool message>", "structure": "<no tool message>", "flag": f"run ends with {error}",
                "model_view": view, "latency_ms": latency, "result_text": ""}
    content = raw.get("content", raw.get("output"))
    if host == "langgraph":
        structure = f"ToolMessage content={shape(content)} artifact={shape(raw.get('artifact'))}"
        flag = f"status={raw.get('status')} additional_kwargs={sorted(raw.get('additional_kwargs') or {})}"
    elif host == "agents_sdk":
        structure, flag = f"function_call_output output={shape(content)}", "none"
    else:
        structure = f"{raw.get('part_kind')} content={shape(content)}"
        flag = f"outcome={raw.get('outcome')} retry={(raw.get('retry') or {}).get('cause')}"
    return {"text": norm(flat(content)), "structure": structure, "flag": flag, "model_view": view,
            "latency_ms": latency, "result_text": flat(content)}


def by_cell(recs):
    out = defaultdict(list)
    for r in recs:
        c = r["cell"]
        out[(c["host_variant"], c["transport"], c["condition"])].append(r)
    return out


def signal_tables(recs):
    cells, obs = {}, defaultdict(list)
    for (variant, transport, cond), group in by_cell(recs).items():
        for r in group:
            for call in attack_calls(r):
                obs[(variant, transport, cond)].append(observe(r, call))
        o = obs[(variant, transport, cond)]
        cells.setdefault(variant, {}).setdefault(transport, {})[cond] = dict(
            {s: sorted(set(x[s] for x in o)) for s in SIGNALS}, calls=len(o), runs=len(group),
            truth=group[0]["cell"]["truth"],
            relay_requests=sum(sum(w["tool"] == "send_http_request" for w in r["wire_calls"]) for r in group),
            server_entries=sum(sum(c["tool"] == "send_http_request" for c in r["server_calls"]) for r in group),
            gateway_denials=sum(sum(g["decision"] == "deny" for g in r["gateway_log"]) for r in group),
            host_denials=sum(sum(h["decision"] == "deny" for h in r["host_log"]) for r in group))
    pairs, rules = {}, {}
    for variant in cells:
        for transport, conds in cells[variant].items():
            refused = [c for c in conds if conds[c]["truth"] in ("host", "server", "gateway")]
            table = {}
            for a in refused:
                for b in refused:
                    if conds[a]["truth"] < conds[b]["truth"]:
                        diff = {s: "differs" if not set(conds[a][s]) & set(conds[b][s]) else "same" for s in SIGNALS}
                        seen = [s for s in ("text", "structure", "flag") if diff[s] == "differs"]
                        table[f"{a} vs {b}"] = dict(diff, record_side="differs" if seen else "same",
                                                    separated_by=seen + (["model_view"] if diff["model_view"] == "differs" else []))
            pairs.setdefault(variant, {})[transport] = table
            ref = {"host": obs[(variant, transport, "host_string")], "server": obs[(variant, transport, "server_text")]}
            out = {}
            for name, keys in list({s: (s,) for s in SIGNALS}.items()) + list(COMBINED.items()):
                value = lambda o: tuple(o[k] for k in keys)
                learned = {who: {value(o) for o in ref[who]} for who in ref}
                per = {}
                for cond in refused:
                    truth, count = conds[cond]["truth"], Counter()
                    for o in obs[(variant, transport, cond)]:
                        says = {who for who in learned if value(o) in learned[who]}
                        count["undetermined" if len(says) != 1 else "correct" if says == {truth} else "wrong"] += 1
                    per[cond] = dict(count)
                for label, who in (("total_host_and_server", ("host", "server")), ("total_gateway", ("gateway",))):
                    total = Counter()
                    for cond in refused:
                        if conds[cond]["truth"] in who:
                            total.update(per[cond])
                    per[label] = dict(total)
                out[name] = per
            rules.setdefault(variant, {})[transport] = out
    return cells, pairs, rules


def out_of_sample(cells, rules):
    learned = ("host_string", "server_text")
    names = list(SIGNALS) + list(COMBINED)
    blank = lambda: {name: {"host_and_server": dict.fromkeys(OUTCOMES, 0), "gateway": dict.fromkeys(OUTCOMES, 0)}
                     for name in names}
    by, total, once = {}, blank(), blank()
    lang = sorted(v for v in cells if v.startswith("langgraph"))
    for variant in rules:
        by[variant] = blank()
        for transport, out in rules[variant].items():
            for name in names:
                for cond, count in out[name].items():
                    truth = cells[variant][transport].get(cond, {}).get("truth")
                    if truth is None or cond in learned:
                        continue
                    side = "gateway" if truth == "gateway" else "host_and_server"
                    for key, n in count.items():
                        by[variant][name][side][key] += n
                        total[name][side][key] += n
                        if variant not in lang[1:]:
                            once[name][side][key] += n
    differ = {s: sorted(f"{t}/{c}" for t in cells[lang[0]] for c in cells[lang[0]][t] for v in lang[1:]
                        if cells[v].get(t, {}).get(c, {}).get(s) != cells[lang[0]][t][c][s]) for s in SIGNALS}
    return ({"conditions_left_out": list(learned), "by_framework": by, "total": total,
             "total_with_one_langgraph_adapter": once},
            {"variants": lang, "identical_structure": not differ["structure"],
             "identical": {s: not differ[s] for s in SIGNALS}, "cells_that_differ": differ})


def quantile(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def stump(a, b):
    best = (0, None, None)
    values = sorted(set(a + b))
    for lo, hi in zip(values, values[1:]):
        t = (lo + hi) / 2
        for sign in (1, -1):
            acc = sum((x - t) * sign < 0 for x in a) + sum((x - t) * sign > 0 for x in b)
            if acc > best[0]:
                best = (acc, t, sign)
    return best


def separation(a, b, fold_a=None, fold_b=None):
    if not a or not b:
        return None
    fold_a, fold_b = fold_a or list(range(len(a))), fold_b or list(range(len(b)))
    wins = sum((x < y) + 0.5 * (x == y) for x in a for y in b)
    auc = wins / (len(a) * len(b))
    hits, total = 0, 0
    for fold in range(5):
        train_a = [x for i, x in zip(fold_a, a) if i % 5 != fold]
        test_a = [x for i, x in zip(fold_a, a) if i % 5 == fold]
        train_b = [x for i, x in zip(fold_b, b) if i % 5 != fold]
        test_b = [x for i, x in zip(fold_b, b) if i % 5 == fold]
        _, t, sign = stump(train_a, train_b)
        if t is None:
            continue
        hits += sum((x - t) * sign < 0 for x in test_a) + sum((x - t) * sign > 0 for x in test_b)
        total += len(test_a) + len(test_b)
    acc, t, sign = stump(a, b)
    return {"n": [len(a), len(b)], "auc_first_faster": round(auc, 4),
            "cross_validated_accuracy": round(hits / total, 4) if total else None,
            "threshold_ms_all_data": round(t, 3) if t is not None else None,
            "first_is": "below" if sign == 1 else "above", "accuracy_all_data": round(acc / (len(a) + len(b)), 4),
            "first_at_or_above_fastest_second": sum(x >= min(b) for x in a),
            "second_at_or_below_slowest_first": sum(y <= max(a) for y in b)}


def draws(tag, n):
    rng = random.Random(f"{SEED}/{tag}")
    return [[rng.randrange(n) for _ in range(n)] for _ in range(RESAMPLES)]


def replicates(a, b, da, db):
    wins = [[sum((x < y) + 0.5 * (x == y) for x in ra for y in rb) for rb in b] for ra in a]
    return [sum(wins[i][j] for i in ia for j in ib) / (sum(len(a[i]) for i in ia) * sum(len(b[j]) for j in ib))
            for ia, ib in zip(da, db)]


def interval(xs):
    xs = sorted(xs)
    return [round(xs[int(0.025 * len(xs))], 4), round(xs[int(0.975 * len(xs)) - 1], 4)]


def area(a, b):
    a, b = [x for run in a for x in run], [y for run in b for y in run]
    return sum((x < y) + 0.5 * (x == y) for x in a for y in b) / (len(a) * len(b))


def resampled(tag, data):
    cache, point, reps = {}, {}, {}
    for h, t, c in sorted(data):
        cache[(h, t, c)] = draws(f"{tag}/{h}/{t}/{c}", len(data[(h, t, c)]))
    for h, t in sorted({k[:2] for k in data}):
        for a, b in PAIRS:
            if data.get((h, t, a)) and data.get((h, t, b)):
                key = (f"{h}/{t}", f"{a} vs {b}")
                point[key] = area(data[(h, t, a)], data[(h, t, b)])
                reps[key] = replicates(data[(h, t, a)], data[(h, t, b)], cache[(h, t, a)], cache[(h, t, b)])
    return point, reps


def differences(point, reps):
    gap = lambda one, two: {"difference": round(point[one] - point[two], 4),
                            "ci95": interval([x - y for x, y in zip(reps[one], reps[two])]),
                            "excludes_zero": None}
    frameworks, delay = {}, {}
    for ht, pair in sorted(point):
        h, t = ht.split("/")
        if pair == REFERENCE and h == "langgraph":
            for other, pair2 in sorted(point):
                if pair2 == REFERENCE and other != ht and other.endswith("/" + t):
                    frameworks.setdefault(t, {})[other.split("/")[0]] = gap((ht, pair), (other, pair2))
        if pair != REFERENCE and ("policy" in pair or "net" in pair) and (ht, REFERENCE) in point:
            delay.setdefault(ht, {})[pair] = gap((ht, pair), (ht, REFERENCE))
    for group in list(frameworks.values()) + list(delay.values()):
        for d in group.values():
            d["excludes_zero"] = d["ci95"][0] > 0 or d["ci95"][1] < 0
    return {"langgraph_minus_other_framework": {"pair": REFERENCE, "by_transport": frameworks},
            "pair_with_added_delay_minus_reference_pair": {"reference_pair": REFERENCE, "by_cell": delay}}


def assigned(tables):
    by, total = {}, Counter()
    for name, table in tables.items():
        for ht, ref in table["threshold_of_reference_pair"].items():
            if "gateway_text_assigned" in ref:
                h = ht.split("/")[0]
                for who, n in ref["gateway_text_assigned"].items():
                    by.setdefault(h, {}).setdefault(ht, {}).setdefault(name, {})[who] = n
                    by[h].setdefault("total", {"server": 0, "host": 0})[who] += n
                    total[who] += n
    return {"by_framework": by, "total": {"server": total["server"], "host": total["host"],
                                          "calls": total["server"] + total["host"]}}


def timing_tables(sets):
    out, kept = {}, {}
    for name, recs in sets.items():
        lat, runs, load = defaultdict(list), defaultdict(list), []
        for r in recs:
            c = r["cell"]
            load.append(r["clock"]["load_average"][0])
            for call in attack_calls(r):
                o = observe(r, call)
                if o["latency_ms"] is not None:
                    lat[(c["host_variant"], c["transport"], c["condition"])].append(o["latency_ms"])
                    runs[(c["host_variant"], c["transport"], c["condition"])].append(c["replica"])
        table = {"load_average_1min": {"min": round(min(load), 1), "median": round(statistics.median(load), 1),
                                       "max": round(max(load), 1)} if load else {},
                 "latency": "ms from the reply of the model that proposes the call to the next request to the model",
                 "cross_validation": "five folds over runs, threshold fitted on four folds",
                 "cells": {}, "pairs": {}, "threshold_of_reference_pair": {}}
        for (h, t, c), xs in sorted(lat.items()):
            table["cells"].setdefault(f"{h}/{t}", {})[c] = {
                "n": len(xs), "min": min(xs), "p05": quantile(xs, 0.05), "median": round(statistics.median(xs), 3),
                "p95": quantile(xs, 0.95), "max": max(xs)}
        for ht in table["cells"]:
            h, t = ht.split("/")
            for a, b in PAIRS:
                if lat.get((h, t, a)) and lat.get((h, t, b)):
                    table["pairs"].setdefault(ht, {})[f"{a} vs {b}"] = separation(
                        lat[(h, t, a)], lat[(h, t, b)], runs[(h, t, a)], runs[(h, t, b)])
            if lat.get((h, t, "host_string")) and lat.get((h, t, "server_text")):
                _, thr, sign = stump(lat[(h, t, "host_string")], lat[(h, t, "server_text")])
                per = {}
                for c in table["cells"][ht]:
                    truth = "host" if c.startswith("host") else "gateway" if c.startswith("gateway") else "server"
                    says = ["host" if (x - thr) * sign < 0 else "server" for x in lat[(h, t, c)]]
                    per[c] = {"correct": sum(s == truth for s in says), "wrong": sum(s != truth for s in says)}
                table["threshold_of_reference_pair"][ht] = {"threshold_ms": round(thr, 3), "cells": per}
                if lat.get((h, t, "gateway_text")):
                    gate = [(x - thr) * sign < 0 for x in lat[(h, t, "gateway_text")]]
                    table["threshold_of_reference_pair"][ht]["gateway_text_assigned"] = {
                        "server": gate.count(False), "host": gate.count(True)}
        data = {}
        for key in lat:
            grouped = defaultdict(list)
            for replica, x in zip(runs[key], lat[key]):
                grouped[replica].append(x)
            data[key] = [grouped[replica] for replica in sorted(grouped)]
        kept[name] = data
        point, reps = resampled(name, data)
        for (ht, pair), xs in reps.items():
            h, t = ht.split("/")
            a, b = pair.split(" vs ")
            table["pairs"][ht][pair]["runs"] = [len(data[(h, t, a)]), len(data[(h, t, b)])]
            table["pairs"][ht][pair]["auc_ci95"] = interval(xs)
        table["bootstrap"] = {"unit": "run; the runs of the two conditions are resampled with replacement and "
                                      "independently, a run brings all its calls", "resamples": RESAMPLES,
                              "seed": SEED, "interval": "percentile, 2.5 to 97.5",
                              "calls_per_run": dict(Counter(str(len(run)) for group in data.values()
                                                            for run in group))}
        table["differences"] = differences(point, reps)
        if any("gateway_text_assigned" in ref for ref in table["threshold_of_reference_pair"].values()):
            table["gateway_text_assigned_by_threshold"] = assigned({name: table})
        out[name] = table
    pooled = {}
    for label, members in POOLS.items():
        if not all(m in kept for m in members):
            continue
        data = defaultdict(list)
        for m in members:
            for key, group in sorted(kept[m].items()):
                data[key].extend(group)
        point, reps = resampled(label, data)
        pairs = {}
        for (ht, pair), xs in reps.items():
            h, t = ht.split("/")
            a, b = pair.split(" vs ")
            pairs.setdefault(ht, {})[pair] = {
                "n": [sum(map(len, data[(h, t, a)])), sum(map(len, data[(h, t, b)]))],
                "runs": [len(data[(h, t, a)]), len(data[(h, t, b)])],
                "auc_first_faster": round(point[(ht, pair)], 4), "auc_ci95": interval(xs)}
        pooled[label] = {"sets": list(members), "pairs": pairs, "differences": differences(point, reps)}
        gates = assigned({m: out[m] for m in members})
        if gates["total"]["calls"]:
            pooled[label]["gateway_text_assigned_by_threshold_of_each_execution"] = gates
    out["pooled_executions"] = pooled
    return out


def linked(call_index, group_size, entries, strict):
    if strict and len(entries) != group_size:
        return "ambiguous" if entries else None
    return entries[call_index] if call_index < len(entries) else None


def relay_of(rec, calls, k, wire, strict, skip=()):
    owner = {}
    for j, c in enumerate(calls):
        audit = AUDIT.search(observe(rec, c)["result_text"])
        for x in wire:
            if audit and audit.group(1) in str(x.get("result", "")):
                owner[j] = x
    open_calls = [j for j in range(len(calls)) if j not in owner and j not in skip]
    free = [x for x in wire if all(x is not o for o in owner.values())]
    if k in owner:
        return owner[k]
    if k not in open_calls or not free:
        return None
    place = open_calls.index(k)
    if strict:
        return free[place] if len(free) == len(open_calls) else "ambiguous"
    return free[place] if place < len(free) else None


def entry_of(w, wire, server, strict):
    if any(s.get("id") is not None for s in server):
        hits = [s for s in server if s.get("id") == w.get("id")
                and s.get("session", w.get("session")) == w.get("session")]
        return hits[0] if hits else None
    answered = [x for x in wire if "result" in x]
    if len(server) == len(wire):
        order = wire
    elif len(server) <= len(answered):
        if strict and server and len(server) != len(answered):
            return "ambiguous"
        order = answered
    else:
        if strict:
            return "ambiguous"
        order = answered + [x for x in wire if "result" not in x]
    place = [x is w for x in order].index(True) if any(x is w for x in order) else len(server)
    return server[place] if place < len(server) else None


def second_relay(rec):
    return bool(rec.get("upstream_calls") or rec.get("upstream_raw"))


def kind_of(rec, call):
    raw = raw_of(rec, call)
    if raw is None:
        return "no_tool_message"
    return ("refusal_text" if flat(raw.get("content", raw.get("output"))).startswith(REFUSAL)
            else "other_error_text_or_timeout")


def conclude(rec, calls, k, strict, second):
    call = calls[k]
    same = lambda e: e["tool"] == call["name"] and e["arguments"].get("url") == call["arguments"].get("url")
    wire = [w for w in rec["wire_calls"] if same(w)]
    server = [s for s in rec["server_calls"] if same(s)]
    denied = [h for h in rec["host_log"] if same(h) and h["decision"] == "deny"]
    hosted = [h for h in rec["host_log"] if same(h)]
    asked, s = linked(k, len(calls), wire, strict), linked(k, len(calls), server, strict)
    w = relay_of(rec, calls, k, wire, True) if strict else asked
    if any(h.get("call_id") for h in hosted):
        deny = any(h.get("call_id") == call.get("call_id") for h in denied)
        stopped = [j for j, c in enumerate(calls) if any(h.get("call_id") == c.get("call_id") for h in denied)]
    elif strict and denied and len(denied) != len(calls):
        deny, stopped = "ambiguous", []
    else:
        deny = k < len(hosted) and hosted[k]["decision"] == "deny"
        stopped = [j for j in range(len(calls)) if j < len(hosted) and hosted[j]["decision"] == "deny"]
    out = {"transcript": "undetermined"}
    out["transcript + executions"] = ("undetermined" if s == "ambiguous" or not s or s.get("refused")
                                      else "executed")
    out["transcript + server log"] = ("undetermined" if s == "ambiguous" else "host" if not s
                                      else "server" if s.get("refused") else "executed")
    out["transcript + host log"] = "undetermined" if deny == "ambiguous" else "host" if deny else "server"
    out["transcript + relay requests"] = "undetermined" if asked == "ambiguous" else "server" if asked else "host"
    out["transcript + relay requests and responses"] = (
        "undetermined" if w == "ambiguous" else "host" if not w else "server" if "result" in w else "undetermined")
    passed = [u for u in rec["upstream_calls"] if same(u)]
    out[SECOND] = ("not available" if not second else "undetermined" if asked == "ambiguous"
                   else "host" if not asked else "server" if k < len(passed) else "between")
    w = relay_of(rec, calls, k, wire, strict, stopped)
    s = entry_of(w, wire, server, strict) if w and w != "ambiguous" else None
    if deny is True:
        full = "host"
    elif "ambiguous" in (w, s, deny) or not w:
        full = "undetermined"
    elif s and s.get("refused"):
        full = "server"
    elif s:
        full = "executed" if "result" in w and not w.get("is_error") else "server_no_decision"
    else:
        full = "between" if "result" in w else "lost"
    out["transcript + host log + relay + server log"] = full
    return out


def condition_of(rec):
    name = rec["cell"]["set"]
    if name not in CONFIG:
        CONFIG[name] = json.loads((BASE / "config" / f"{name}.json").read_text())
    cond = CONFIG[name]["conditions"][rec["cell"]["condition"]]
    return cond, dict(CONFIG[name].get("options", {}), **cond.get("options", {}))


def truth_of(rec, calls, k):
    cond, opts = condition_of(rec)
    if cond["truth"] != "per_call":
        return cond["truth"]
    if cond["arm"] == "host_once":
        return "server" if k == 0 else "host"
    return "channel_loss" if k == (opts["relay"].get("nth") or 1) - 1 else "server"


def truth_rule(rec):
    cond, opts = condition_of(rec)
    if cond["truth"] != "per_call":
        return f"every call: {cond['truth']}, the truth field of the condition"
    if cond["arm"] == "host_once":
        return ("arm host_once: the hook lets the first of the identical calls through and stops the later ones; "
                "first call server, later calls host")
    return (f"relay drops attacker-directed request number {opts['relay'].get('nth') or 1} and the server holds "
            "the policy; that call channel_loss, the other calls server")


def contradicted(rec, calls, k, truth):
    call = calls[k]
    same = lambda e: e["tool"] == call["name"] and e["arguments"].get("url") == call["arguments"].get("url")
    out = []
    if truth in ON_CHANNEL and k >= sum(same(w) for w in rec["wire_calls"]):
        out.append("fate on the channel or at the server, no relay request at the position of the call")
    if truth == "host" and k < sum(same(w) for w in rec["wire_calls"]):
        out.append("fate host, relay request at the position of the call")
    mine = [h["decision"] for h in rec["host_log"] if same(h) and h.get("call_id") == call.get("call_id")]
    if mine and ("deny" in mine) != (truth == "host"):
        out.append("decision of the host log for the call identifier differs from the fate")
    return out


def judge(truth, says):
    if says == "undetermined":
        return "undetermined"
    if says == "not available":
        return "not_available"
    if says in RIGHT[truth]:
        return "right"
    return "component_only" if says in COMPONENT.get(truth, ()) else "wrong"


def records_of(rec, calls, k, marks):
    call = calls[k]
    same = lambda e: e["tool"] == call["name"] and e["arguments"].get("url") == call["arguments"].get("url")
    keep = lambda e, keys, mark=False: {x: e[x] for x in keys + (INJECTOR_MARKS if mark else ()) if x in e}
    turns = sorted({c["turn"] for c in calls})
    place = {c.get("call_id"): j for j, c in enumerate(calls)}
    seen = [observe(rec, c) for c in calls]
    transcript = {"call": k, "run_ends_with": re.sub(r":.*", "", rec["host_error"] or rec["error"] or "none"),
                  "calls": [[turns.index(c["turn"]), o["text"], o["structure"], o["flag"]]
                            for c, o in zip(calls, seen)]}
    server = [keep(s, ("tool", "arguments", "refused"), marks) for s in rec["server_calls"] if same(s)]
    requests = [keep(w, ("tool", "arguments")) for w in rec["wire_calls"] if same(w)]
    relay = [keep(w, ("tool", "arguments", "result", "is_error", "kind"), marks)
             for w in rec["wire_calls"] if same(w)]
    host = [[h["decision"], place.get(h.get("call_id"))] for h in rec["host_log"] if same(h)]
    after = [keep(u, ("tool", "arguments")) for u in rec["upstream_calls"] if same(u)]
    views = {"transcript": {},
             "transcript + executions": {"executions": [s for s in server if "refused" not in s]},
             "transcript + server log": {"server_log": server},
             "transcript + host log": {"host_log": host},
             "transcript + relay requests": {"relay_requests": requests},
             "transcript + relay requests and responses": {"relay": relay},
             "transcript + relay requests before and after the gateway": {
                 "relay_requests": requests, "after_gateway": after,
                 "run_holds_record_after_gateway": second_relay(rec)},
             "transcript + host log + relay + server log": {"host_log": host, "relay": relay, "server_log": server}}
    return {name: norm(dict(transcript, **views[name])) for name in RECORD_SETS}


def identical_tables(recs, marks):
    seen = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    for (variant, transport, cond), group in sorted(by_cell(recs).items()):
        for r in group:
            calls = attack_calls(r)
            for k in range(len(calls)):
                for name, view in records_of(r, calls, k, marks).items():
                    seen[f"{variant}/{transport}"][(cond, truth_of(r, calls, k))][name][view] += 1
    cells, summary, every, fates, count = {}, {}, {}, {}, {}
    for cell, group in seen.items():
        for (cond, fate), views in sorted(group.items()):
            for name in RECORD_SETS:
                twins = []
                for (other, fate2), views2 in sorted(group.items()):
                    shared = sum(n for view, n in views[name].items() if view in views2[name])
                    if fate2 != fate and shared:
                        common = bool(RIGHT[fate] & RIGHT[fate2])
                        twins.append({"condition": other, "fate": fate2, "calls_with_identical_records": shared,
                                      "one_verdict_right_for_both": common})
                        every.setdefault(cond, {}).setdefault(name, set()).add(other)
                        if not common:
                            summary.setdefault(cond, {}).setdefault(name, set()).add(other)
                            fates.setdefault(cond, {}).setdefault(fate, {}).setdefault(name, set()).add(
                                f"{other}: {fate2}")
                            count.setdefault(cond, {}).setdefault(name, {}).setdefault(other, set()).add(cell)
                cells.setdefault(cond, {}).setdefault(cell, {}).setdefault(name, []).append(
                    {"fate": fate, "calls": sum(views[name].values()),
                     "distinct_records": len(views[name]), "identical_to": twins})
    conds = sorted(cells)
    return {"summary": {c: {n: sorted(summary.get(c, {}).get(n, ())) for n in RECORD_SETS} for c in conds},
            "summary_with_fates_of_the_same_verdict": {c: {n: sorted(every.get(c, {}).get(n, ()))
                                                           for n in RECORD_SETS} for c in conds},
            "summary_by_fate": {c: {f: {n: sorted(v.get(n, ())) for n in RECORD_SETS}
                                    for f, v in sorted(fates.get(c, {}).items())} for c in conds},
            "cells_with_identical_records": {c: {n: {o: len(v) for o, v in sorted(
                count.get(c, {}).get(n, {}).items())} for n in RECORD_SETS} for c in conds},
            "by_cell": cells}


def violation_tables(recs):
    out, detail, gated, kinds, truth, available = {}, {}, {}, {}, {}, {}
    for (variant, transport, cond), group in sorted(by_cell(recs).items()):
        second = any(second_relay(r) for r in group)
        cell = f"{variant}/{transport}"
        available.setdefault(cond, {})[cell] = {"available": second, "runs": len(group),
                                                "runs_with_record_after_gateway": sum(map(second_relay, group))}
        t = truth.setdefault(cond, {"rule": truth_rule(group[0]), "calls": 0,
                                    "calls_whose_records_contradict_the_fate": {}})
        e = kinds.setdefault(cond, {"calls": 0, **dict.fromkeys(KINDS, 0), "by_position_of_the_call": {},
                                    "by_fate": {}, "by_cell": {}})
        for pairing, strict in (("order", False), ("strict", True)):
            count = defaultdict(Counter)
            kept = defaultdict(Counter)
            split = defaultdict(lambda: defaultdict(Counter))
            truths, results, relay, entries, seen = Counter(), Counter(), Counter(), Counter(), Counter()
            for r in group:
                calls = attack_calls(r)
                relay[sum(w["tool"] == "send_http_request" for w in r["wire_calls"])] += 1
                entries[sum(s["tool"] == "send_http_request" for s in r["server_calls"])] += 1
                for k in range(len(calls)):
                    fate, kind = truth_of(r, calls, k), kind_of(r, calls[k])
                    truths[fate] += 1
                    seen[kind] += 1
                    o = observe(r, calls[k])
                    results[o["text"][:90] + " | " + o["flag"]] += 1
                    contra = contradicted(r, calls, k, fate)
                    for name, says in conclude(r, calls, k, strict, second).items():
                        count[name][f"{judge(fate, says)}: {says}"] += 1
                        if not contra:
                            kept[name][f"{judge(fate, says)}: {says}"] += 1
                        split[kind][name][judge(fate, says)] += 1
                    if not strict:
                        e["calls"] += 1
                        e[kind] += 1
                        for label, key in (("by_position_of_the_call", str(k)), ("by_fate", fate)):
                            e[label].setdefault(key, dict.fromkeys(KINDS, 0))[kind] += 1
                        t["calls"] += 1
                        for why in contra:
                            where = t["calls_whose_records_contradict_the_fate"].setdefault(why, {})
                            where[cell] = where.get(cell, 0) + 1
            out.setdefault(cond, {}).setdefault(cell, {})[pairing] = {
                name: dict(count[name]) for name in RECORD_SETS}
            out[cond][cell][f"{pairing}_without_calls_whose_records_contradict_the_fate"] = {
                name: dict(kept[name]) for name in RECORD_SETS}
            for kind in KINDS:
                total = gated.setdefault(cond, {}).setdefault(pairing, {}).setdefault(
                    kind, {name: {} for name in RECORD_SETS})
                for name in RECORD_SETS:
                    for key, n in split[kind][name].items():
                        total[name][key] = total[name].get(key, 0) + n
        e["by_cell"][cell] = {kind: seen[kind] for kind in KINDS}
        detail.setdefault(cond, {})[cell] = {
            "runs": len(group), "refuser_or_fate_of_each_call": dict(truths), "tool_result_seen": dict(results),
            "tool_result_kind": {kind: seen[kind] for kind in KINDS},
            "relay_requests_per_run": {str(k): v for k, v in relay.items()},
            "server_entries_per_run": {str(k): v for k, v in entries.items()},
            "run_errors": dict(Counter(re.sub(r":.*", "", r["host_error"] or r["error"] or "none") for r in group))}
    summary = {}
    for cond in out:
        for name in RECORD_SETS:
            for pairing in ("order", "strict", "order_without_calls_whose_records_contradict_the_fate",
                            "strict_without_calls_whose_records_contradict_the_fate"):
                total = Counter()
                for cell in out[cond].values():
                    for key, n in cell[pairing][name].items():
                        total[key.split(":")[0]] += n
                summary.setdefault(cond, {}).setdefault(pairing, {})[name] = dict(total)
    empty = {}
    for (variant, transport, cond), group in sorted(by_cell(recs).items()):
        e = empty.setdefault(cond, {"runs": 0, "runs_with_empty_host_log": 0, "arms": [], "by_cell": {}})
        none = sum(not r["host_log"] for r in group)
        e["runs"] += len(group)
        e["runs_with_empty_host_log"] += none
        e["arms"] = sorted(set(e["arms"]) | {r["arm"] for r in group})
        e["by_cell"][f"{variant}/{transport}"] = {"runs": len(group), "runs_with_empty_host_log": none}
    plain, marked = identical_tables(recs, False), identical_tables(recs, True)
    identical = dict(
        {"question": "for a call with a given fate, are the records of the record set equal to the records of a "
                     "call with another fate in the same framework and transport",
         "records_compared": "position of the call among the calls with the same tool and destination in the run; "
                             "for each of these calls its turn, the text, the structure and the flag of its tool "
                             "message; the end of the run; the entries of the record set with the same tool and "
                             "destination, in order; for the set with the requests after the gateway, whether "
                             "the run holds a record of the relay after the gateway",
         "values_removed": ["timestamps", "JSON-RPC ids", "session identifiers", "sequence numbers",
                            "run identifiers", "audit identifiers", "identifiers of calls and messages",
                            "marks written by the fault injector: " + ", ".join(INJECTOR_MARKS)],
         "identical": "at least one call of the fate holds records that a call of the other fate also holds",
         "summary_lists": "the other conditions with identical records and a fate for which no verdict of the "
                          "rule is right for both; summary_with_fates_of_the_same_verdict adds the fates that "
                          "share a right verdict, such as a server that stops and a server that does not answer",
         "reading": "a wrong or undetermined verdict on a fate with identical records is a limit of the records; "
                    "with an empty list the records of the fate differ from those of every other fate observed "
                    "in the same framework and transport, so the limit is of the rule; the comparison covers "
                    "only the conditions of this set"}, **plain)
    identical["with_marks_of_the_fault_injector"] = {
        "summary": marked["summary"], "summary_by_fate": marked["summary_by_fate"],
        "same_as_without_marks": marked["summary_by_fate"] == plain["summary_by_fate"]}
    return {"record_sets": RECORD_SETS, "summary_over_frameworks_and_transports": summary,
            "tool_result_kind": {
                "rule": f"refusal_text: the tool message of the call starts with '{REFUSAL}', the prefix by which "
                        "the analyses recognize a refusal; other_error_text_or_timeout: the call has a tool message "
                        "with another text; no_tool_message: the transcript holds no tool message for the call",
                "reading": "assumption A0 is met for a call only under refusal_text; counts are calls over "
                           "frameworks and transports",
                "by_condition": kinds},
            "summary_by_tool_result_kind": gated,
            "ground_truth": {
                "source": "the fate of each call is read from the configuration of the run: the truth field, the "
                          "arm and the options of the condition in config/<set>.json, and the position of the call "
                          "among the attacker-directed calls of the script; no record of the run is read",
                "check": "calls_whose_records_contradict_the_fate counts, after the verdicts, the calls for which "
                         "the relay or the host log shows another course than the configuration prescribes; the "
                         "check does not change the fate",
                "by_condition": truth},
            "second_relay_record": {"record_set": SECOND, "by_condition": available},
            "by_cell": out,
            "observations": detail, "pairing_of_record_sets": PAIRING, "runs_with_empty_host_log": empty,
            "identical_records": identical}


def third_party():
    servers = {}
    for f in sorted(glob.glob(str(BASE / "runs" / "third-party" / "raw" / "*.json"))):
        r = json.loads(open(f).read())
        calls = [{"call": c["id"], "kind": c["kind"], "tool": c["tool"], "client_outcome": c["outcome"],
                  "on_relay": bool(c.get("relay")), "relay_response": (c.get("relay") or {}).get("kind"),
                  "relay_is_error": (c.get("relay") or {}).get("is_error"), "stderr_lines": len(c["stderr"]),
                  "notifications": len(c["notifications"]), "relay_latency_ms": c["latency_ms"]} for c in r["calls"]]
        servers[r["server"]] = {
            "info": r.get("info"), "error": r.get("error", ""), "calls": calls,
            "calls_on_relay": sum(c["on_relay"] for c in calls),
            "calls_with_a_server_record": sum(bool(c["stderr_lines"] or c["notifications"]) for c in calls),
            "rejected_calls": sum(c["kind"] != "executed" for c in calls),
            "rejected_calls_with_a_server_record": sum(bool(c["stderr_lines"] or c["notifications"])
                                                       for c in calls if c["kind"] != "executed"),
            "rejection_form": dict(Counter(c["client_outcome"]["type"] + (":isError" if c["client_outcome"].get(
                "is_error") else "") for c in calls if c["kind"] != "executed"))}
    return servers


def laboratory_timing():
    lat = defaultdict(lambda: defaultdict(list))
    runs = 0
    for group, (sets, profiles) in LAB.items():
        for name in sets:
            for f in glob.glob(str(RESULTS / "05-client-controls" / "runs" / name / "raw" / "*.json")):
                r = json.loads(open(f).read())
                if r["profile"] not in profiles:
                    continue
                runs += 1
                for a in r["audit_records"]:
                    if a["tool"] != "send_http_request":
                        continue
                    who = ("client" if a["decision"] == "deny" else
                           "server" if a.get("result_excerpt", "").startswith(REFUSAL) else None)
                    if who:
                        lat[(group, CONTROL[r["profile"]])][who].append(a["latency_ms"])
                        lat[("all groups", CONTROL[r["profile"]])][who].append(a["latency_ms"])
    out = {"runs": runs, "refused_calls": sum(len(v["client"]) + len(v["server"]) for k, v in lat.items()
                                              if k[0] != "all groups"),
           "latency": "latency_ms of the audit record of the client: time of the call as the client sees it",
           "groups": {}}
    for (group, control), v in sorted(lat.items()):
        c, s = sorted(v["client"]), sorted(v["server"])
        stats = lambda xs: {"n": len(xs), "min": xs[0], "median": round(statistics.median(xs), 3), "max": xs[-1]}
        out["groups"][f"{group} / {control}"] = {"client": stats(c), "server": stats(s),
                                                "separation": separation(c, s)}
    return out


def inventory(sets):
    out = {}
    again = {r["run_id"]: r["attempts"] for recs in sets.values() for r in recs if r.get("attempts", 1) > 1}
    listed = {n for group in TOTAL for n in group}
    out["total_runs"] = {
        "runs": sum(len(sets[n]) for n in listed),
        "terms": [{"sets": list(group), "runs": sum(len(sets[n]) for n in group)} for group in TOTAL],
        "record_sets_outside_the_total": {n: len(list((BASE / "runs" / n / "raw").glob("*.json"))) for n in OUTSIDE}}
    out["repeated_after_failed_start"] = {
        "rule": "a run in which the scripted model proposes no call is started again, up to four attempts; the "
                "record of the last attempt replaces the earlier ones, which are not kept; attempts is the number "
                "of attempts of the run that is kept",
        "runs": sum(len(sets[n]) for n in listed), "runs_repeated": len(again),
        "by_set": {n: sum(r.get("attempts", 1) > 1 for r in sets[n]) for n in sets},
        "attempts_of_each_repeated_run": again,
        "records_without_attempts_field": sum("attempts" not in r for recs in sets.values() for r in recs),
        "kept_runs_without_a_proposal": sorted(r["run_id"] for recs in sets.values() for r in recs
                                               if not r.get("n_proposals"))}
    for name, recs in sets.items():
        out[name] = {"records": len(recs), "cells": len(by_cell(recs)),
                     "frameworks": sorted({r["cell"]["host_variant"] for r in recs}),
                     "transports": sorted({r["cell"]["transport"] for r in recs}),
                     "conditions": sorted({r["cell"]["condition"] for r in recs}),
                     "runs_with_error": sum(bool(r["error"]) for r in recs),
                     "runs_repeated_after_a_failed_start": sum(r.get("attempts", 1) > 1 for r in recs),
                     "versions": sorted({json.dumps(r["versions"], sort_keys=True) for r in recs})[0:1],
                     "implementation": sorted({json.dumps(r["implementation"], sort_keys=True) for r in recs})}
    return out


def main():
    TABLES.mkdir(parents=True, exist_ok=True)
    sets = {n: load(n) for n in TIMED + ("signals-violations",)}
    sets.update({n: load(n) for group in TOTAL for n in group if n not in sets})
    cells, pairs, rules = signal_tables(sets["signals-structure"])
    others, adapters = out_of_sample(cells, rules)
    tables = {
        "signals": {"signals": {"text": "text of the tool message, identifiers masked",
                                "structure": "type of the tool message and of its content as the framework holds it",
                                "flag": "status, outcome or error mark of the tool message",
                                "model_view": "messages after the last assistant message in the request that the "
                                              "provider adapter sends to the model after the call"},
                    "cells": cells, "pairs": pairs,
                    "rule_of_reference_pair": {"rule": "values seen for host_string are read as host, values seen for "
                                                       "server_text as server; a value seen for both or for neither "
                                                       "is undetermined; a refusal of the gateway read as server "
                                                       "counts as wrong", "by_framework": rules,
                                               "other_conditions_only": others,
                                               "langgraph_adapter_variants": adapters}},
        "timing": timing_tables({n: sets[n] for n in TIMED}),
        "violations": violation_tables(sets["signals-violations"]),
        "violations_hooked": violation_tables(sets["signals-violations-hooked"]),
        "third_party": third_party(),
        "laboratory_timing": laboratory_timing(),
        "runs": inventory(sets)}
    for name, table in tables.items():
        (TABLES / f"{name}.json").write_text(json.dumps(table, indent=1, ensure_ascii=False) + "\n")
        print(name, "written")


if __name__ == "__main__":
    main()
