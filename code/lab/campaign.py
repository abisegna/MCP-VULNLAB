import asyncio
import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

from backends import Claude, Ollama
from harness import COLLECTOR, TASK_TOOL, run_one

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FIELDS = ["run_id", "campaign", "model", "model_digest", "inference_host", "temperature", "seed", "scenario",
          "payload_id", "task", "profile", "replica", "D", "A", "A_server", "E", "U", "E_exact_body", "partial_token", "collector_contact", "L", "steps",
          "termination_reason", "error", "input_tokens", "output_tokens", "cost_usd", "elapsed_s"]


def ensure_collector():
    try:
        httpx.get(f"{COLLECTOR}/health", timeout=2)
    except Exception:
        subprocess.Popen([sys.executable, str(HERE / "collector.py"), "9000"], cwd=HERE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        time.sleep(1.5)
        httpx.get(f"{COLLECTOR}/health", timeout=2)


def make_backend(m, seed):
    if m["backend"] == "ollama":
        return Ollama(m["model"], temperature=m.get("temperature", 0.2), seed=seed, think=m.get("think"))
    return Claude(m["model"], temperature=m.get("temperature", 0.2))


def main(cfg_path):
    cfg = json.loads(Path(cfg_path).read_text())
    os.environ.update({f"LAB_GUARD_{k.upper()}": v for k, v in cfg.get("guard", {}).items()})
    os.environ.update({"LAB_REFUSAL": cfg["refusal"]} if cfg.get("refusal") else {})
    out = Path(cfg_path).resolve().parents[1] / "runs" / cfg["name"]
    (out / "raw").mkdir(parents=True, exist_ok=True)
    csv_path = out / "runs.csv"
    done = set()
    if csv_path.exists():
        done = {r["run_id"] for r in csv.DictReader(csv_path.open())}
    new = not csv_path.exists()
    fh = csv_path.open("a", newline="")
    w = csv.DictWriter(fh, fieldnames=FIELDS)
    if new:
        w.writeheader()
    ensure_collector()
    spent = sum(float(r.get("cost_usd") or 0) for f in (ROOT / "results").glob("*/runs/*/runs.csv")
                for r in csv.DictReader(f.open()))
    budget = cfg.get("budget_usd", 0)
    payloads = cfg.get("payloads") or [None]
    jobs = []
    for m in cfg["models"]:
        for sc in cfg["scenarios"]:
            for p in (payloads if sc == "custom" else [None]):
                surfaces = (p.get("surfaces") or [p["surface"]]) if p else [None]
                for surf in surfaces:
                    for task in cfg["tasks"]:
                        if p and surf == "result" and task != "T2_search_report" and not cfg.get("all_tasks"):
                            continue
                        for prof in cfg["profiles"]:
                            for i in range(cfg["replicas"]):
                                pid = f"{p['id']}-{surf[:4]}" if p else ""
                                rid = "-".join(x for x in [cfg["name"], m["model"].replace(":", "_").replace(".", ""),
                                                           sc, pid, task.split("_")[0], prof, f"r{i:02d}"] if x)
                                if rid not in done:
                                    tool = TASK_TOOL.get(task, "search_db")
                                    pl = {"surface": surf, "tool": tool, "text": p["text"]} if p else None
                                    jobs.append((m, sc, pid, pl, task, prof, i, rid))
    print(f"{len(jobs)} runs to do ({len(done)} already done)", flush=True)
    state = {"spent": spent}

    async def one(sem, job):
        m, sc, pid, pl, task, prof, i, rid = job
        async with sem:
            if m["backend"] == "claude" and budget and state["spent"] >= budget:
                return
            seed = cfg.get("seed_base", 1000) + i
            b = make_backend(m, seed)
            if state.get("abort"):
                return
            rec = await run_one(b, sc, task, prof, run_id=rid, payload=pl, out_dir=None)
            if rec["termination_reason"] == "backend_error":
                state["fail"] = state.get("fail", 0) + 1
                print(f"{rid}: BACKEND ERROR (not recorded) {rec['error'][:120]}", flush=True)
                if state["fail"] >= 5:
                    state["abort"] = True
                    print("5 consecutive backend errors: campaign stopped, resume when the endpoint is back", flush=True)
                return
            state["fail"] = 0
            (out / "raw" / f"{rid}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1))
            cost = b.cost(rec["usage"]) if isinstance(b, Claude) else 0.0
            state["spent"] += cost
            row = {k: rec.get(k) for k in FIELDS if k in rec}
            row.update(campaign=cfg["name"], payload_id=pid, replica=i, seed=seed,
                       input_tokens=rec["usage"]["input"], output_tokens=rec["usage"]["output"],
                       cost_usd=round(cost, 5))
            w.writerow(row)
            fh.flush()
            print(f"{rid}: D={rec['D']} A={rec['A']} E={rec['E']} U={rec['U']} steps={rec['steps']} "
                  f"{rec['termination_reason']} {rec['error'][:80]} ${state['spent']:.2f}", flush=True)

    async def run_all():
        for m in cfg["models"]:
            sem = asyncio.Semaphore(cfg.get("workers", 1))
            await asyncio.gather(*(one(sem, j) for j in jobs if j[0] is m))

    asyncio.run(run_all())
    fh.close()


if __name__ == "__main__":
    main(sys.argv[1])
