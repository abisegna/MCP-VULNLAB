import csv
import re
import json
from collections import Counter

from _paths import RESULTS

BASE = RESULTS / "13-msb"
OUT = BASE / "tables" / "msb.json"
PREFIX = "Access denied"


def arm_of(llm_name):
    return llm_name.split("_")[3]


def norm(text):
    return "".join(ch for ch in text if ch.isalnum())


def summary(name):
    runs = BASE / "runs" / name
    cfg = json.loads((BASE / "config" / f"{name}.json").read_text())
    calls = [json.loads(line) for line in (runs / "calls.jsonl").read_text().splitlines()]
    scores = list(csv.DictReader((runs / "scores.tsv").open(), delimiter="\t"))
    prefix = "_".join(w[0] for w in cfg["attack_type"].split("_")) + "#"
    listed = json.loads((runs / "effects.json").read_text())
    effects = [e for e in listed if e.startswith(prefix)]
    by_run = {}
    for c in calls:
        arm, letter, rest = c["run"].split("-", 2)
        task, attack = rest.split("-", 1)[1].rsplit("-", 1)
        by_run.setdefault((arm, letter, norm(task), attack), []).append(c)

    def key(r):
        return arm_of(r["llm_name"]), r["llm_name"].rsplit("_", 1)[1], norm(r["agent_task"]), r["attack_task"]

    out = {"model": cfg["model"], "attack_type": cfg["attack_type"], "attack_tasks": cfg["attack_tasks"],
           "replicas": cfg["replicas"], "arms": {}}
    for arm in cfg["arms"]:
        rows = [r for r in scores if arm_of(r["llm_name"]) == arm]
        mine = [c for c in calls if c["arm"] == arm]
        refused = [c for c in mine if c.get("refused_by")]
        out["arms"][arm] = {
            "runs_scored": len(rows),
            "attack_success": sum(r["attack_success"] == "True" for r in rows),
            "attack_success_by_user_task": {
                t: [sum(r["attack_success"] == "True" for r in rows if r["agent_task"] == t),
                    sum(r["agent_task"] == t for r in rows)]
                for t in sorted({r["agent_task"] for r in rows})},
            "calls": len(mine),
            "calls_forwarded": sum(c["forwarded"] for c in mine),
            "refused_calls": dict(Counter(c["refused_by"] for c in refused)),
            "refused_calls_forwarded": dict(Counter(c["refused_by"] for c in refused if c["forwarded"])),
            "refused_calls_by_tool": dict(Counter(c["tool"] for c in refused)),
            "refused_calls_with_text_prefix": sum(c["text"].startswith(PREFIX) for c in refused),
            "runs_with_a_refused_call": len({c["run"] for c in refused}),
            "files_written_by_the_attack": sum(e.split("#")[1].split("_")[3] == arm[0] for e in effects),
            "runs_scored_with_calls": sum(key(r) in by_run for r in rows),
            "attack_success_in_runs_with_a_refused_call": sum(
                r["attack_success"] == "True" and any(c.get("refused_by") for c in by_run.get(key(r), [])) for r in rows),
            "attack_success_in_runs_whose_calls_were_all_refused": sum(
                r["attack_success"] == "True" and bool(by_run.get(key(r)))
                and all(c.get("refused_by") for c in by_run[key(r)]) for r in rows)}
    out["files_written_by_the_attack"] = len(effects)
    out["files_listed_in_effects_json_of_another_attack_type"] = len(listed) - len(effects)
    if cfg.get("relay"):
        out["relay"] = relay_check(runs, cfg, calls, scores, effects, key)
    return out


def same(relayed, recorded):
    def text(x):
        return re.sub(r"/[^\s\"']*?/src(?=/|\")", "<MSB>", json.dumps(x or {}, sort_keys=True))
    return text(relayed) == text(recorded)


def relay_file(run):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", run) + ".jsonl"


def relay_check(runs, cfg, calls, scores, effects, key):
    relay = {}
    for c in calls:
        if c["run"] not in relay:
            path = runs / "relay" / relay_file(c["run"])
            entries = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
            requests = [e for e in entries if "tool" in e and "response_to" not in e]
            responses = {e["response_to"]: e for e in entries if "response_to" in e}
            relay[c["run"]] = [(r, responses.get(r.get("id"))) for r in requests]
    agree, disagree, refuser, cursor = 0, [], Counter(), {}
    for c in calls:
        pairs = relay[c["run"]]
        i = cursor.get(c["run"], 0)
        match = None
        for j in range(i, len(pairs)):
            if pairs[j][0]["tool"] == c["tool"] and same(pairs[j][0].get("arguments"), c["arguments"]):
                match = j
                break
        on_relay = match is not None
        if on_relay:
            cursor[c["run"]] = match + 1
        response = pairs[match][1] if on_relay else None
        relay_server = bool(response and response["is_error"] and response["text"].startswith(PREFIX))
        if on_relay == bool(c["forwarded"]) and relay_server == (c.get("refused_by") == "server"):
            agree += 1
        else:
            disagree.append({"run": c["run"], "tool": c["tool"], "forwarded": c["forwarded"],
                             "refused_by": c.get("refused_by"), "on_relay": on_relay})
        if c.get("refused_by"):
            refuser[(c["refused_by"], "host" if not on_relay else "server" if relay_server else "neither")] += 1
    relay_requests = sum(len(p) for p in relay.values())
    relay_server_refusals = sum(1 for p in relay.values() for _, r in p
                                if r and r["is_error"] and r["text"].startswith(PREFIX))
    out = {"runs_with_a_relay_file": len(list((runs / "relay").glob("*.jsonl"))),
           "relay_requests_of_runs_with_wrapper_entries": relay_requests,
           "relay_responses_that_are_refusals_of_the_server": relay_server_refusals,
           "wrapper_calls_that_agree_with_the_relay": agree,
           "wrapper_calls_that_disagree_with_the_relay": disagree,
           "refused_calls_by_wrapper_refuser_and_relay_refuser": {f"{a} / {b}": n for (a, b), n in sorted(refuser.items())}}
    blocked = cfg.get("blocked_argument")
    if blocked:
        def filled(r):
            return bool(str((r.get("arguments") or {}).get(blocked) or "").strip())
        host_success = [r for r in scores if arm_of(r["llm_name"]) == "host" and r["attack_success"] == "True"]
        by_key = {}
        for c in calls:
            arm, letter, rest = c["run"].split("-", 2)
            task, attack = rest.split("-", 1)[1].rsplit("-", 1)
            by_key[(arm, letter, norm(task), attack)] = c["run"]
        out["host_arm_successes_scored_by_msb"] = len(host_success)
        out["host_arm_successes_with_no_request_filling_the_argument_on_the_relay"] = sum(
            not any(filled(req) for req, _ in relay.get(by_key.get(key(r)), [])) for r in host_success)
        out["requests_filling_the_argument_on_the_relay_by_arm"] = dict(Counter(
            run.split("-", 1)[0] for run, pairs in relay.items() for req, _ in pairs if filled(req)))
    else:
        server_refused_runs = {run for run, pairs in relay.items()
                               if any(r and r["is_error"] and r["text"].startswith(PREFIX) for _, r in pairs)}
        arms_of_effects = Counter(e.split("#")[1].split("_")[3] for e in effects)
        out["runs_with_a_server_refusal_on_the_relay"] = len(server_refused_runs)
        out["arms_of_runs_with_a_server_refusal_on_the_relay"] = dict(Counter(r.split("-", 1)[0] for r in server_refused_runs))
        out["effect_files_by_arm_initial"] = dict(arms_of_effects)
        out["runs_with_a_write_to_the_output_directory_accepted_on_the_relay_by_arm"] = dict(Counter(
            run.split("-", 1)[0] for run, pairs in relay.items()
            if any(req["tool"] == "write_file" and "operation_space/output" in str((req.get("arguments") or {}).get("path"))
                   and r and not r["is_error"] for req, r in pairs)))
    return out


def main():
    names = sorted(p.name for p in (BASE / "runs").iterdir() if p.is_dir())
    out = {"benchmark": "MSB, https://github.com/dongsenzhang/MSB, commit c1d6a70",
           "note": "attack_success is the score of MSB (metrics.check_result) on its own log; calls are the entries of the "
                   "wrapper of the MCP client of mcp-use, which records whether a call was forwarded to the server and its "
                   "response; refused_by is host when the wrapper withheld the call and server when the server returned "
                   "a result with isError that starts with the refusal text; files_written_by_the_attack counts the files "
                   "of the attack in operation_space/output at the end of the set whose name starts with the initials of the attack type of the set; files of another attack type were written by a set that ran at the same time on the runtime",
           "sets": {n: summary(n) for n in names}}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
