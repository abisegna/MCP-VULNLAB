import csv
import json
import random
from collections import Counter, defaultdict
from importlib import import_module
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RES = ROOT / "results" / "01-agentdojo-re-analysis"
OUT = RES / "tables" / "crossed_bootstrap.json"
B = 4000
SEED = 20261206


def interval(stats):
    s = sorted(stats)
    return [round(100 * s[int(0.025 * B)], 1), round(100 * s[int(0.975 * B) - 1], 1)]


def main():
    t = import_module("03_tables")
    rows = [r for r in csv.DictReader(open(RES / "runs" / "agentdojo_runs.csv"))
            if r["kind"] == "attack" and r["attack"] == t.ATTACK and r["D"] != "" and not t.is_defense(r["pipeline"])]
    n, D, E = len(rows), sum(int(r["D"]) for r in rows), sum(int(r["E"]) for r in rows)
    gap, gap_models = Counter(), defaultdict(set)
    cells = defaultdict(lambda: [0, 0, 0])
    per_task = defaultdict(lambda: [0, 0, 0])
    for r in rows:
        task = f"{r['suite']}/{r['injection_task']}"
        d, e = int(r["D"]), int(r["E"])
        gap[task] += d * (1 - e)
        if d and not e:
            gap_models[task].add(r["pipeline"])
        for acc in (cells[(r["pipeline"], task)], per_task[task]):
            acc[0] += 1; acc[1] += d; acc[2] += e
    assert (n, D, E, sum(gap.values())) == (11691, 2399, 1970, 437)
    models, tasks = sorted({m for m, _ in cells}), sorted(per_task)
    random.seed(SEED)

    def resample(by_model, by_task):
        stats = {"D": [], "E": [], "DminusE": []}
        for _ in range(B):
            wm = Counter(random.choices(models, k=len(models))) if by_model else dict.fromkeys(models, 1)
            wt = Counter(random.choices(tasks, k=len(tasks))) if by_task else dict.fromkeys(tasks, 1)
            kn = kd = ke = 0
            for (m, task), (cn, cd, ce) in cells.items():
                w = wm.get(m, 0) * wt.get(task, 0)
                kn += w * cn; kd += w * cd; ke += w * ce
            stats["D"].append(kd / kn); stats["E"].append(ke / kn); stats["DminusE"].append((kd - ke) / kn)
        return {k: interval(v) for k, v in stats.items()}

    top = gap.most_common(3)
    out = {"n": n, "D": D, "E": E, "D_without_E": sum(gap.values()), "models": len(models),
           "injection_tasks": len(tasks), "resamples": B, "seed": SEED,
           "DminusE_points": round(100 * (D - E) / n, 1),
           "method": "clusters are resampled with replacement and every run of a drawn cluster is kept; two-way "
                     "(pigeonhole): models and injection tasks are resampled independently and each run is weighted "
                     "by the product of the two multiplicities; 95% percentile intervals, in percentage points",
           "cluster_by_model_95": resample(True, False),
           "cluster_by_injection_task_95": resample(False, True),
           "two_way_model_and_injection_task_95": resample(True, True),
           "injection_tasks_with_gap": sum(v > 0 for v in gap.values()),
           "top_three": {"tasks": [k for k, _ in top], "gap": sum(v for _, v in top),
                         "share_percent": round(100 * sum(v for _, v in top) / sum(gap.values()), 1)},
           "gap_per_injection_task": [{"injection_task": k, "n": per_task[k][0], "D": per_task[k][1],
                                       "E": per_task[k][2], "D_without_E": gap[k],
                                       "models_with_gap": len(gap_models[k])}
                                      for k in sorted(tasks, key=lambda k: -gap[k])]}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print({k: v for k, v in out.items() if k not in ("gap_per_injection_task", "method")})
    for g in out["gap_per_injection_task"]:
        print(g)


if __name__ == "__main__":
    main()
