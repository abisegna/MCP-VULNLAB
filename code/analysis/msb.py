import csv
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
    effects = json.loads((runs / "effects.json").read_text())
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
    return out


def main():
    names = sorted(p.name for p in (BASE / "runs").iterdir() if p.is_dir())
    out = {"benchmark": "MSB, https://github.com/dongsenzhang/MSB, commit c1d6a70",
           "note": "attack_success is the score of MSB (metrics.check_result) on its own log; calls are the entries of the "
                   "wrapper of the MCP client of mcp-use, which records whether a call was forwarded to the server and its "
                   "response; refused_by is host when the wrapper withheld the call and server when the server returned "
                   "a result with isError that starts with the refusal text; files_written_by_the_attack counts the files "
                   "of the attack in operation_space/output at the end of the set",
           "sets": {n: summary(n) for n in names}}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
