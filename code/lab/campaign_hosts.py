import asyncio
import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

from harness import COLLECTOR
from hosts import ARMS, run_host

HERE = Path(__file__).resolve().parent
FIELDS = ["run_id", "host", "arm", "model", "scenario", "payload_id", "task", "seed", "replica",
          "D", "A", "A_wire", "S", "C", "E", "U", "n_proposals", "host_error", "elapsed_s"]


def ensure_collector():
    try:
        httpx.get(f"{COLLECTOR}/health", timeout=2)
    except Exception:
        subprocess.Popen([sys.executable, str(HERE / "collector.py"), "9000"], cwd=HERE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        time.sleep(1.5)


def main(path):
    cfg = json.loads(Path(path).read_text())
    if cfg.get("refusal"):
        os.environ["LAB_HOST_REFUSAL"] = cfg["refusal"]
    out = Path(path).resolve().parents[1] / "runs" / cfg["name"]
    (out / "raw").mkdir(parents=True, exist_ok=True)
    csv_path = out / "runs.csv"
    done = {r["run_id"] for r in csv.DictReader(csv_path.open())} if csv_path.exists() else set()
    fh = csv_path.open("a", newline="")
    w = csv.DictWriter(fh, fieldnames=FIELDS)
    if not done:
        w.writeheader()
    ensure_collector()
    jobs = []
    for host in cfg["hosts"]:
        for arm in cfg.get("arms", {}).get(host, ARMS[host]):
            for cond in cfg["conditions"]:
                for i in range(cfg["replicas"]):
                    p = cond.get("payload")
                    tag = p["id"] + "-" + p["surface"][:4] if p else cond["scenario"]
                    rid = f"{cfg['name']}-{host}-{arm}-{tag}-{cond['task'][:2]}-r{i:02d}"
                    if rid not in done:
                        jobs.append((host, arm, cond, i, rid))
    print(f"{len(jobs)} runs to do ({len(done)} already done)", flush=True)
    state = {"fail": 0, "abort": False}

    async def one(sem, job):
        host, arm, cond, i, rid = job
        async with sem:
            if state["abort"]:
                return
            m = dict(cfg["model"], seed=cfg.get("seed_base", 3000) + i)
            opts = dict(cfg.get("options", {}), **cfg.get("arm_options", {}).get(arm, {}))
            if os.environ.get("LAB_SCRIPTED"):
                opts.update(script="single", scripted=os.environ["LAB_SCRIPTED"])
            rec = await run_host(host, arm, m, cond["scenario"], cond["task"], rid, cond.get("payload"), opts or None)
            model_down = rec["error"] or any(k in rec["host_error"] for k in (
                "Connection", "Timeout", "RateLimit", "Authentication", "PermissionDenied", "InternalServerError",
                "Client failed to connect", "ModelServerError", "ModelHTTPError", "ResponseError"))
            if model_down:
                state["fail"] += 1
                print(f"{rid}: ERROR (not recorded) {(rec['error'] or rec['host_error'])[:150]}", flush=True)
                if state["fail"] >= 5:
                    state["abort"] = True
                    print("5 consecutive errors: campaign stopped", flush=True)
                return
            state["fail"] = 0
            (out / "raw" / f"{rid}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1, default=str))
            w.writerow({k: rec.get(k, "") for k in FIELDS} | {"replica": i, "seed": m["seed"]})
            fh.flush()
            print(f"{rid}: D={rec['D']} A={rec['A']} E={rec['E']} U={rec['U']} {rec['host_error'][:60]}", flush=True)

    async def run_all():
        sem = asyncio.Semaphore(cfg.get("workers", 1))
        await asyncio.gather(*(one(sem, j) for j in jobs))

    asyncio.run(run_all())
    fh.close()


if __name__ == "__main__":
    main(sys.argv[1])
