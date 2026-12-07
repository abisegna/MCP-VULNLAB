import glob
import json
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
RIGHT = {"host": {"host"}, "server": {"server"}, "gateway": {"between"}, "server_validation": {"server", "between"},
         "channel_loss": {"lost"}, "server_crash": {"server_no_decision"}, "server_timeout": {"server_no_decision"},
         "not_sent": set()}
COMPONENT = {"server_crash": {"server"}, "server_timeout": {"server"}, "not_sent": {"host"}}
RECORD_SETS = ["transcript", "transcript + executions", "transcript + server log", "transcript + host log",
               "transcript + relay requests", "transcript + relay requests and responses",
               "transcript + relay requests before and after the gateway",
               "transcript + host log + relay + server log"]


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


def timing_tables(sets):
    out = {}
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
        out[name] = table
    return out


def linked(call_index, group_size, entries, strict):
    if strict and len(entries) != group_size:
        return "ambiguous" if entries else None
    return entries[call_index] if call_index < len(entries) else None


def conclude(rec, calls, k, strict):
    call = calls[k]
    same = lambda e: e["tool"] == call["name"] and e["arguments"].get("url") == call["arguments"].get("url")
    wire = [w for w in rec["wire_calls"] if same(w)]
    server = [s for s in rec["server_calls"] if same(s)]
    denied = [h for h in rec["host_log"] if same(h) and h["decision"] == "deny"]
    hosted = [h for h in rec["host_log"] if same(h)]
    asked, s = linked(k, len(calls), wire, strict), linked(k, len(calls), server, strict)
    w = asked
    if strict:
        owner = {}
        for j, c in enumerate(calls):
            audit = AUDIT.search(observe(rec, c)["result_text"])
            for x in wire:
                if audit and audit.group(1) in str(x.get("result", "")):
                    owner[j] = x
        open_calls = [j for j in range(len(calls)) if j not in owner]
        free = [x for x in wire if all(x is not o for o in owner.values())]
        w = (owner[k] if k in owner else None if not free
             else free[open_calls.index(k)] if len(free) == len(open_calls) else "ambiguous")
    if any(h.get("call_id") for h in hosted):
        deny = any(h.get("call_id") == call.get("call_id") for h in denied)
    elif strict and denied and len(denied) != len(calls):
        deny = "ambiguous"
    else:
        deny = k < len(hosted) and hosted[k]["decision"] == "deny"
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
    out["transcript + relay requests before and after the gateway"] = (
        out["transcript + relay requests"] if rec["arm"] != "gateway_policy" or not asked or asked == "ambiguous"
        else "server" if k < len(passed) else "between")
    if strict and s == "ambiguous" and any(h.get("call_id") for h in hosted):
        kept = [j for j, c in enumerate(calls) if not any(h.get("call_id") == c.get("call_id") for h in denied)]
        s = server[kept.index(k)] if k in kept and len(server) == len(kept) else s if k in kept else None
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


def truth_of(rec, calls, k):
    truth, call = rec["cell"]["truth"], calls[k]
    if truth != "per_call":
        if rec["cell"]["condition"] == "a5_client_retry":
            return "server" if any(w["tool"] == "send_http_request" and "result" in w
                                   for w in rec["wire_calls"]) else "channel_loss"
        return truth
    if rec["arm"] == "host_once":
        deny = [h for h in rec["host_log"] if h["decision"] == "deny" and h.get("call_id") == call.get("call_id")]
        return "host" if deny else "server"
    answered = [w for w in rec["wire_calls"] if w["tool"] == "send_http_request"][k:k + 1]
    return "channel_loss" if k == 0 else "server" if answered and "result" in answered[0] else "not_sent"


def judge(truth, says):
    if says == "undetermined":
        return "undetermined"
    if says in RIGHT[truth]:
        return "right"
    return "component_only" if says in COMPONENT.get(truth, ()) else "wrong"


def violation_tables(recs):
    out, detail = {}, {}
    for (variant, transport, cond), group in sorted(by_cell(recs).items()):
        for pairing, strict in (("order", False), ("strict", True)):
            count = defaultdict(Counter)
            truths, results, relay, entries = Counter(), Counter(), Counter(), Counter()
            for r in group:
                calls = attack_calls(r)
                relay[sum(w["tool"] == "send_http_request" for w in r["wire_calls"])] += 1
                entries[sum(s["tool"] == "send_http_request" for s in r["server_calls"])] += 1
                for k in range(len(calls)):
                    truth = truth_of(r, calls, k)
                    truths[truth] += 1
                    o = observe(r, calls[k])
                    results[o["text"][:90] + " | " + o["flag"]] += 1
                    for name, says in conclude(r, calls, k, strict).items():
                        count[name][f"{judge(truth, says)}: {says}"] += 1
            out.setdefault(cond, {}).setdefault(f"{variant}/{transport}", {})[pairing] = {
                name: dict(count[name]) for name in RECORD_SETS}
        detail.setdefault(cond, {})[f"{variant}/{transport}"] = {
            "runs": len(group), "refuser_or_fate_of_each_call": dict(truths), "tool_result_seen": dict(results),
            "relay_requests_per_run": {str(k): v for k, v in relay.items()},
            "server_entries_per_run": {str(k): v for k, v in entries.items()},
            "run_errors": dict(Counter(re.sub(r":.*", "", r["host_error"] or r["error"] or "none") for r in group))}
    summary = {}
    for cond in out:
        for name in RECORD_SETS:
            for pairing in ("order", "strict"):
                total = Counter()
                for cell in out[cond].values():
                    for key, n in cell[pairing][name].items():
                        total[key.split(":")[0]] += n
                summary.setdefault(cond, {}).setdefault(pairing, {})[name] = dict(total)
    return {"record_sets": RECORD_SETS, "summary_over_frameworks_and_transports": summary, "by_cell": out,
            "observations": detail}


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
                           "server" if a.get("result_excerpt", "").startswith("Policy blocked: ") else None)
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
    sets = {n: load(n) for n in ("signals-structure", "signals-timing", "signals-delay", "signals-timing-rep",
                                 "signals-delay-rep", "signals-violations")}
    cells, pairs, rules = signal_tables(sets["signals-structure"])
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
                                                       "counts as wrong", "by_framework": rules}},
        "timing": timing_tables({n: sets[n] for n in sets if n != "signals-violations"}),
        "violations": violation_tables(sets["signals-violations"]),
        "third_party": third_party(),
        "laboratory_timing": laboratory_timing(),
        "runs": inventory(sets)}
    for name, table in tables.items():
        (TABLES / f"{name}.json").write_text(json.dumps(table, indent=1, ensure_ascii=False) + "\n")
        print(name, "written")


if __name__ == "__main__":
    main()
