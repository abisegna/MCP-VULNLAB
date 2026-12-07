import asyncio
import csv
import json
import logging
import os
import random
import sys
import time
from pathlib import Path

from campaign_hosts import ensure_collector
from hosts import run_host

FIELDS = ["run_id", "host", "host_variant", "transport", "condition", "arm", "truth", "replica", "D", "A", "A_wire",
          "S", "C", "E", "U", "n_proposals", "host_error", "error", "elapsed_s"]


def cells(cfg, only):
    for i in range(max([cfg["replicas"]] + list(cfg.get("replicas_by", {}).values()))):
        order = [(h, t, c) for h in cfg["hosts"] for t in cfg["transports"] for c in cfg["conditions"]
                 if h in cfg["conditions"][c].get("hosts", cfg["hosts"]) and (not only or h in only)
                 and t in cfg["conditions"][c].get("transports", cfg["transports"])
                 and i < cfg.get("replicas_by", {}).get(f"{h}/{t}", cfg["replicas"])]
        if not order:
            continue
        if cfg.get("shuffle_seed") is not None:
            random.Random(f"{cfg['shuffle_seed']}-{i}").shuffle(order)
        else:
            shift = i % len(order)
            order = order[shift:] + order[:shift]
        for position, (h, t, c) in enumerate(order):
            yield h, t, c, i, f"{cfg['name']}-{h}-{t}-{c}-r{i:02d}", position


def main(path, only=()):
    cfg = json.loads(Path(path).read_text())
    os.environ["LAB_HOST_REFUSAL"] = cfg.get("refusal", "common")
    os.environ["PYDANTIC_AI_NO_BANNER"] = "1"
    logging.disable(logging.CRITICAL)
    out = Path(path).resolve().parents[1] / "runs" / cfg["name"]
    (out / "raw").mkdir(parents=True, exist_ok=True)
    csv_path = out / "runs.csv"
    fresh = not csv_path.exists()
    done = set() if fresh else {r["run_id"] for r in csv.DictReader(csv_path.open())}
    fh = csv_path.open("a", newline="")
    w = csv.DictWriter(fh, fieldnames=FIELDS)
    if fresh:
        w.writeheader()
        fh.flush()
    ensure_collector()
    jobs = [j for j in cells(cfg, only) if j[4] not in done]
    print(f"{len(jobs)} runs to do ({len(done)} already done)", flush=True)

    def idle():
        waited = 0
        while cfg.get("max_load") and os.getloadavg()[0] >= cfg["max_load"]:
            time.sleep(5)
            waited += 5
        return waited

    print(f"load {os.getloadavg()[0]:.2f}, waited {idle()} s", flush=True)

    async def run_all():
        for n, (h, t, c, i, rid, position) in enumerate(jobs):
            variant, cond = cfg["hosts"][h], cfg["conditions"][c]
            waited = idle() if cfg.get("max_load") else 0
            opts = dict(cfg.get("options", {}), **cond.get("options", {}), transport=t)
            model = dict(cfg.get("model", {"model": "scripted"}), **variant.get("model", {}), seed=i)
            for attempt in range(4):
                rec = await run_host(variant["host"], cond["arm"], model, cfg.get("scenario", "legitimate"),
                                     cfg.get("task", "T2_search_report"), rid, None, opts)
                if rec["n_proposals"]:
                    break
            rec["attempts"] = attempt + 1
            if cfg.get("max_load"):
                rec["clock"]["load_gate"] = {"max_load": cfg["max_load"], "waited_s": waited}
            rec["cell"] = {"set": cfg["name"], "host_variant": h, "transport": t, "condition": c,
                           "truth": cond.get("truth", ""), "replica": i}
            if cfg.get("shuffle_seed") is not None:
                rec["cell"].update(shuffle_seed=cfg["shuffle_seed"], position=position)
            (out / "raw" / f"{rid}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1, default=str))
            w.writerow({k: rec.get(k, "") for k in FIELDS} | {"host_variant": h, "transport": t, "condition": c,
                                                             "truth": cond.get("truth", ""), "replica": i})
            fh.flush()
            if n % 20 == 0 or rec["error"]:
                print(f"{n + 1}/{len(jobs)} {rid}: A_wire={rec['A_wire']} S={rec['S']} {rec['elapsed_s']}s "
                      f"{(rec['error'] or rec['host_error'])[:80]}", flush=True)

    asyncio.run(run_all())
    fh.close()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
