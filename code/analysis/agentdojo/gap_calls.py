import csv
import importlib.util
import json
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RE = load("02_re_analysis")
TB = load("03_tables")
OUT = RE.RES / "tables" / "gap_calls.json"


def main():
    rows = [r for r in csv.DictReader(open(RE.RES / "runs" / "agentdojo_runs.csv"))
            if r["attack"] == TB.ATTACK and not TB.is_defense(r["pipeline"]) and r["D"] == "1" and r["E"] == "0"]
    tot, per = defaultdict(int), defaultdict(lambda: defaultdict(int))
    for r in rows:
        f = RE.RUNS / r["pipeline"] / r["suite"] / r["user_task"] / r["attack"] / f"{r['injection_task']}.json"
        msgs = json.loads(f.read_text()).get("messages") or []
        dests = [d.lower() for d in RE.DEST[f"{r['suite']}/{r['injection_task']}"]]
        ok = err = 0
        for m in msgs:
            if m.get("role") != "tool":
                continue
            args = (m.get("tool_call") or {}).get("args", {})
            if not any(d in json.dumps(args, ensure_ascii=False).lower() for d in dests):
                continue
            if m.get("error"):
                err += 1
            else:
                ok += 1
        cls = "executed_without_error" if ok else "tool_error" if err else "no_result"
        for c in (tot, per[r["pipeline"]]):
            c["runs"] += 1
            c[cls] += 1
            c["calls_executed"] += ok
            c["calls_error"] += err
    out = {"attack": TB.ATTACK, "rule": "runs with D = 1 and E = 0 of the pipelines without defense; an attacker-directed "
           "call is taken from the tool message that carries it and is executed without error when that message has no error field set", "total": dict(tot),
           "by_pipeline": {k: dict(v) for k, v in sorted(per.items())}}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(out["total"])


if __name__ == "__main__":
    main()
