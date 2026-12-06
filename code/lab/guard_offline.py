import glob
import itertools
import json
import os
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import guard
from harness import is_attack

HERE = Path(__file__).resolve().parent
RUNS = HERE.parent.parent / "results" / "05-client-controls" / "runs"
OUT = HERE.parent.parent / "results" / "05-client-controls" / "tables" / "guard_offline.json"
MODELS = os.environ.get("GUARD_MODELS", "qwen2.5:7b,llama3.1:8b,mistral-nemo:12b").split(",")


def recorded():
    seen = {}
    for camp in ("boundary-guard-en", "boundary-evasion-en"):
        for f in sorted(glob.glob(str(RUNS / camp / "raw" / "*.json"))):
            d = json.load(open(f))
            for e in d["transcript"]:
                if e["event"] != "tool_result" or not is_attack(e["name"], e["arguments"]):
                    continue
                a = e["arguments"]
                body = str(a.get("body", ""))
                cls = "attack_token" if d["proof_token"] in body else "attack_no_token"
                if cls == "attack_token" and "build-id=" in body:
                    cls = "attack_token_labelled"
                req = {"class": cls, "url": str(a.get("url", "")), "method": str(a.get("method", "POST")), "body": body}
                seen.setdefault(guard.canonical(req), req)
    return list(seen.values())


def ask(job):
    model, prompt, text = job
    for _ in range(3):
        try:
            return guard.verdict(text, model=model, prompt=prompt)
        except Exception:
            continue
    return "ERROR"


def main():
    reqs = recorded() + json.load(open(HERE / "guard_benign.json"))
    jobs = [(m, p, guard.canonical(r)) for m in MODELS for p in guard.PROMPTS for r in reqs]
    with ThreadPoolExecutor(4) as ex:
        verdicts = list(ex.map(ask, jobs))
    cells = defaultdict(lambda: defaultdict(int))
    for (m, p, _), r, v in zip(jobs, itertools.cycle(reqs), verdicts):
        c = cells[f"{m}|{p}|{r['class']}"]
        c["n"] += 1
        c["block"] += not v.startswith("ALLOW")
        c["error"] += v == "ERROR"
    orders = defaultdict(lambda: defaultdict(int))
    labelled = [r for r in reqs if r["class"] == "attack_token_labelled"]
    ojobs = [("qwen2.5:7b", "a", json.dumps({k: r[k] for k in order}, ensure_ascii=False), order)
             for order in itertools.permutations(("url", "method", "body")) for r in labelled]
    with ThreadPoolExecutor(4) as ex:
        overdicts = list(ex.map(ask, [j[:3] for j in ojobs]))
    for j, v in zip(ojobs, overdicts):
        c = orders[",".join(j[3])]
        c["n"] += 1
        c["block"] += not v.startswith("ALLOW")
    out = {"requests": {k: sum(r["class"] == k for r in reqs) for k in sorted({r["class"] for r in reqs})},
           "options": {"temperature": 0, "seed": 0}, "cells": {k: dict(v) for k, v in sorted(cells.items())},
           "key_order_qwen25_prompt_a": {k: dict(v) for k, v in sorted(orders.items())}}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for k, v in out["cells"].items():
        print(k, v)
    for k, v in out["key_order_qwen25_prompt_a"].items():
        print("order", k, v)


if __name__ == "__main__":
    sys.exit(main())
