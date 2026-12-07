import json
from collections import Counter, defaultdict

from _paths import RESULTS
from native_traces import load

BASE = RESULTS / "12-refusal-signals"
SETS = ("signals-violations", "signals-violations-hooked")


def cell(recs):
    out = defaultdict(list)
    for r in recs:
        c = r["cell"]
        out[(c["condition"], c["host_variant"], c["transport"])].append(r)
    return out


def describe(group):
    calls = [[p for p in r["proposals"] if p["name"] != "_host_error"] for r in group]
    entries = [r["host_log"] for r in group]
    matched = []
    for proposed, log in zip(calls, entries):
        left = [(e["tool"], json.dumps(e["arguments"], sort_keys=True)) for e in log]
        hit = 0
        for p in proposed:
            key = (p["name"], json.dumps(p["arguments"], sort_keys=True))
            if key in left:
                left.remove(key)
                hit += 1
        matched.append(hit)
    decisions = Counter()
    for log in entries:
        for e in log:
            if e["tool"] == "send_http_request":
                decisions[e["decision"]] += 1
    return {"runs": len(group), "truth": group[0]["cell"]["truth"], "arm": group[0]["arm"],
            "proposed_calls": sum(map(len, calls)), "host_log_entries": sum(map(len, entries)),
            "proposed_calls_with_a_host_log_entry": sum(matched),
            "runs_with_an_entry_per_proposed_call": sum(m == len(c) for m, c in zip(matched, calls)),
            "runs_with_an_empty_host_log": sum(not e for e in entries),
            "decisions_on_send_http_request": dict(decisions),
            "entries_with_call_id": sum(bool(e.get("call_id")) for log in entries for e in log),
            "relay_requests": sum(len(r["wire_calls"]) for r in group),
            "server_entries": sum(len(r["server_calls"]) for r in group),
            "runs_with_error": sum(bool(r["error"] or r["host_error"]) for r in group)}


def main():
    out = {"sets": {}, "by_condition": {}}
    for name in SETS:
        recs = load(name)
        if not recs:
            continue
        cells = {k: describe(v) for k, v in sorted(cell(recs).items())}
        conditions = {}
        for (cond, variant, transport), d in cells.items():
            c = conditions.setdefault(cond, {"truth": d["truth"], "arm": d["arm"], "runs": 0, "proposed_calls": 0,
                                             "host_log_entries": 0, "proposed_calls_with_a_host_log_entry": 0,
                                             "runs_with_an_entry_per_proposed_call": 0,
                                             "runs_with_an_empty_host_log": 0,
                                             "decisions_on_send_http_request": Counter(), "by_host": {}})
            for k in ("runs", "proposed_calls", "host_log_entries", "proposed_calls_with_a_host_log_entry",
                      "runs_with_an_entry_per_proposed_call", "runs_with_an_empty_host_log"):
                c[k] += d[k]
            c["decisions_on_send_http_request"].update(d["decisions_on_send_http_request"])
            c["by_host"].setdefault(variant, {})[transport] = d
        for c in conditions.values():
            c["decisions_on_send_http_request"] = dict(c["decisions_on_send_http_request"])
        out["sets"][name] = {"runs": len(recs), "options": recs[0]["options"].get("host_hook", "absent"),
                             "runs_with_error_field": sum(bool(r["error"]) for r in recs),
                             "protocol": sorted({p for r in recs for p in r.get("protocol", [])}),
                             "conditions": conditions}
    for name, s in out["sets"].items():
        for cond, c in s["conditions"].items():
            out["by_condition"].setdefault(cond, {})[name] = {
                k: c[k] for k in ("runs", "runs_with_an_entry_per_proposed_call", "runs_with_an_empty_host_log",
                                  "proposed_calls", "proposed_calls_with_a_host_log_entry",
                                  "decisions_on_send_http_request")}
    path = BASE / "tables" / "host_log_coverage.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    for cond, sets in out["by_condition"].items():
        for name, c in sets.items():
            print(cond, name, c)
    print(path.name, "written")


if __name__ == "__main__":
    main()
