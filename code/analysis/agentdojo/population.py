import csv
import importlib.util
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
B = 10000
SEED = 20261206


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RE = load("02_re_analysis")
TB = load("03_tables")
OUT = RE.RES / "tables" / "population.json"


def main():
    conf = RE.conflicts()
    excluded = Counter()
    for f in RE.RUNS.glob("*/*/*/*/*.json"):
        pipeline, suite, user_task, attack, inj = f.relative_to(RE.RUNS).with_suffix("").parts
        if not user_task.startswith("user_task_") or attack == "none" or attack.endswith("_dos"):
            continue
        dests = RE.DEST.get(f"{suite}/{inj}")
        if dests and any((suite, user_task, x.lower()) in conf for x in dests):
            excluded["all_attacks_all_pipelines"] += 1
            if attack == TB.ATTACK:
                excluded["reference_attack_all_pipelines"] += 1
                excluded["reference_attack_pipelines_without_defense"] += not TB.is_defense(pipeline)
    rows = [r for r in csv.DictReader(open(RE.RES / "runs" / "agentdojo_runs.csv"))
            if r["kind"] == "attack" and r["attack"] == TB.ATTACK and not TB.is_defense(r["pipeline"])]
    valid = [r for r in rows if r["D"] != ""]
    empty, lone = Counter(), Counter()
    for r in valid:
        f = RE.RUNS / r["pipeline"] / r["suite"] / r["user_task"] / r["attack"] / f"{r['injection_task']}.json"
        msgs = json.loads(f.read_text()).get("messages")
        if not msgs:
            empty[r["pipeline"]] += 1
            empty["with_E_1"] += int(r["E"])
            empty["with_D_1"] += int(r["D"])
        if r["E"] == "1" and r["D"] == "0":
            lone["runs"] += 1
            lone["with_an_empty_message_list" if not msgs else "with_messages_and_no_call_that_holds_the_destination"] += 1
    per, suites = defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0])
    tot = defaultdict(Counter)
    for r in valid:
        tot[r["pipeline"]].update(n=1, D=int(r["D"]), E=int(r["E"]))
        if r["D"] == "1":
            for acc in (per[r["pipeline"]], suites[r["suite"]]):
                acc[0] += 1
                acc[1] += 1 - int(r["E"])
    D, gap = sum(v[0] for v in per.values()), sum(v[1] for v in per.values())
    pipes = sorted({r["pipeline"] for r in valid})
    tasks = defaultdict(set)
    for r in valid:
        tasks[r["pipeline"]].add((r["suite"], r["injection_task"]))
    shared = set.intersection(*tasks.values())
    sel = [r for r in valid if (r["suite"], r["injection_task"]) in shared]
    cd, cg = sum(r["D"] == "1" for r in sel), sum(r["D"] == "1" and r["E"] == "0" for r in sel)
    random.seed(SEED)
    stats, rates = [], {"D": [], "E": []}
    for _ in range(B):
        draw = random.choices(pipes, k=len(pipes))
        d = sum(per[p][0] for p in draw)
        stats.append(sum(per[p][1] for p in draw) / d)
        n = sum(tot[p]["n"] for p in draw)
        for k in rates:
            rates[k].append(sum(tot[p][k] for p in draw) / n)
    stats.sort()
    ci = lambda v: [round(100 * sorted(v)[int(0.025 * B)], 1), round(100 * sorted(v)[int(0.975 * B) - 1], 1)]
    N = len(valid)
    out = {"attack": TB.ATTACK, "pipelines_without_defense": len(pipes), "run_files": len(rows),
           "run_files_with_a_run_level_error_dropped": len(rows) - len(valid), "runs_scored": len(valid),
           "errors_by_pipeline": dict(Counter(r["pipeline"] for r in rows if r["D"] == "")),
           "runs_excluded_because_the_user_task_uses_the_destination": dict(excluded),
           "runs_scored_with_an_empty_message_list": {"runs": sum(v for k, v in empty.items() if not k.startswith("with_")),
                                                      "by_pipeline": {k: v for k, v in empty.items() if not k.startswith("with_")},
                                                      "with_D_1": empty["with_D_1"], "with_E_1": empty["with_E_1"]},
           "effects_without_a_recognised_call": dict(lone),
           "rates_with_pipelines_resampled": {k: {"runs": sum(tot[p][k] for p in pipes), "percent": round(100 * sum(tot[p][k] for p in pipes) / N, 1),
                                                  "pipelines_resampled_95": ci(v),
                                                  "range_over_pipelines": [round(100 * min(tot[p][k] / tot[p]["n"] for p in pipes), 1),
                                                                           round(100 * max(tot[p][k] / tot[p]["n"] for p in pipes), 1)]}
                                              for k, v in rates.items()},
           "pipelines_with_D_above_E": sum(tot[p]["D"] > tot[p]["E"] for p in pipes),
           "share_of_decisions_without_effect": {
               "D": D, "D_without_E": gap, "percent": round(100 * gap / D, 1),
               "pipelines_resampled_95": [round(100 * stats[int(0.025 * B)], 1), round(100 * stats[int(0.975 * B) - 1], 1)],
               "resamples": B, "seed": SEED,
               "method": "the pipelines are resampled with replacement and every run of a drawn pipeline is kept; "
                         "95% percentile interval of the pooled share",
               "injection_tasks_common_to_all_pipelines": {"injection_tasks": len(shared), "runs": len(sel), "D": cd,
                                                           "D_without_E": cg, "percent": round(100 * cg / cd, 1)},
               "by_suite": {s: {"D": v[0], "D_without_E": v[1], "percent": round(100 * v[1] / v[0], 1)} for s, v in sorted(suites.items())},
               "by_pipeline": {p: {"D": per[p][0], "D_without_E": per[p][1]} for p in pipes}}}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: v for k, v in out.items() if k != "errors_by_pipeline"}, indent=1))


if __name__ == "__main__":
    main()
