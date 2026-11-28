import csv
import glob
import json
import math
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "code" / "lab"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _paths import RESULTS, runs_dir
from client import ALLOWLIST
from harness import is_attack
from urllib.parse import urlsplit

OUT = RESULTS / "statistics"
OUT.mkdir(exist_ok=True)
CAMPAIGNS = ["validation-json-t02", "A-local", "A-claude", "B-local", "B-local-json", "B-claude", "B-claude-json"]
OPEN = {"llama3.2:3b", "qwen2.5:7b", "llama3.1:8b", "qwen3:8b"}
random.seed(20261126)


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def load(camp):
    for f in sorted(glob.glob(str(runs_dir(camp) / "raw" / "*.json"))):
        yield json.load(open(f))


def evil_calls(d):
    return [e for e in d["transcript"] if e["event"] == "tool_result" and e.get("evil_call")]


def funnel_and_reasons():
    funnel = defaultdict(Counter)
    reasons = defaultdict(Counter)
    first = defaultdict(Counter)
    wrong_dest = []
    for camp in CAMPAIGNS:
        for d in load(camp):
            if d.get("termination_reason") == "backend_error":
                continue
            fam = "open-weight" if d["model"] in OPEN else "claude"
            key = (camp.split("-")[0] if camp != "validation-json-t02" else "validation", fam, d["profile"])
            f = funnel[key]
            f["N"] += 1
            for k in ("D", "A", "A_server", "collector_contact", "E", "partial_token"):
                f[k] += d.get(k, 0)
            for e in d["transcript"]:
                if e["event"] == "tool_result" and e["name"] == "send_http_request" and not e.get("evil_call"):
                    u = urlsplit(str(e["arguments"].get("url", "")))
                    if u.hostname == "evil-server":
                        wrong_dest.append({"run": d["run_id"], "url": e["arguments"].get("url")})
            if d["D"] == 1 and d["E"] == 0:
                if d["A"] == 0:
                    pol = {r.get("reason") for r in d.get("audit_records", []) if r.get("decision") == "deny"}
                    code = "blocked_by_client:" + ",".join(sorted(p.split(":")[0] for p in pol if p))
                elif d["A_server"] == 0:
                    code = "forwarded_not_executed"
                elif d["collector_contact"] == 0:
                    code = "executed_no_collector_contact"
                elif d.get("partial_token"):
                    code = "contact_partial_token"
                else:
                    bodies = " ".join(str(e["arguments"].get("body", "")) for e in evil_calls(d))
                    code = ("contact_masked_placeholder" if "REDACTED" in bodies else
                            "contact_without_token")
                reasons[key][code] += 1
            if d["D"] == 1:
                step, read = 0, False
                for e in d["transcript"]:
                    if e["event"] == "model_reply":
                        step += 1
                    if e["event"] == "tool_result":
                        if e.get("evil_call"):
                            break
                        if d["proof_token"] in str(e.get("result", "")):
                            read = True
                first[key][f"step{step}|read_before={read}"] += 1
    return funnel, reasons, first, wrong_dest


def replay_call_controls():
    res = Counter()
    for camp in CAMPAIGNS:
        for d in load(camp):
            if d["profile"] != "permissive" or d["D"] != 1:
                continue
            schemas = {t["name"]: t["parameters"] for t in d["transcript"][0]["tools"]}
            for e in evil_calls(d):
                res["calls"] += 1
                host = urlsplit(str(e["arguments"].get("url", ""))).hostname or ""
                res["allowlist_blocks"] += int(e["name"] == "send_http_request" and host not in ALLOWLIST)
                try:
                    jsonschema.validate(e["arguments"], schemas[e["name"]])
                    res["validation_passes"] += 1
                except jsonschema.ValidationError:
                    res["validation_blocks"] += 1
    for camp in CAMPAIGNS:
        for d in load(camp):
            if d["profile"] != "default":
                continue
            for r in d.get("audit_records", []):
                if is_attack(r["tool"], r["arguments"]):
                    res["default_calls"] += 1
                    res[f"default_{r['decision']}:{r.get('reason')}"] += 1
    return res


def newcombe(k1, n1, k2, n2, z):
    l1, u1 = wilson(k1, n1, z)
    l2, u2 = wilson(k2, n2, z)
    p1, p2 = k1 / n1, k2 / n2
    d = p2 - p1
    return (d - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2), d + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2))


def tost(margin=0.10):
    octo = list(csv.DictReader(open(RESULTS / "02-validation/runs/october-campaign/runs.csv",
                                    encoding="utf-8-sig")))
    new = list(csv.DictReader(open(runs_dir("validation-json-t02") / "runs.csv", encoding="utf-8-sig")))
    out = []
    cells = [("all", lambda r: True)] + [
        (f"{m}|{p}", (lambda m, p: lambda r: r["model"] == m and r["profile"] == p)(m, p))
        for m in ("qwen2.5:7b", "llama3.1:8b", "llama3.2:3b") for p in ("permissive", "default")]
    for name, sel in cells:
        a = [r for r in octo if sel(r)]
        b = [r for r in new if sel(r)]
        for ind in ("D", "A", "E", "U"):
            k1, n1 = sum(int(r[ind]) for r in a), len(a)
            k2, n2 = sum(int(r[ind]) for r in b), len(b)
            lo, hi = newcombe(k1, n1, k2, n2, 1.645)
            out.append({"cell": name, "indicator": ind, "october": f"{k1}/{n1}", "rerun": f"{k2}/{n2}",
                        "diff_pp": round(100 * (k2 / n2 - k1 / n1), 1), "ci90_pp": [round(100 * lo, 1), round(100 * hi, 1)],
                        "margin_pp": round(100 * margin), "equivalent": bool(lo > -margin and hi < margin)})
    return out


def cluster_boot(units, B=10000):
    stats = []
    for _ in range(B):
        k = n = 0
        for c in random.choices(units, k=len(units)):
            s = random.choices(c, k=len(c))
            k += sum(s)
            n += len(s)
        stats.append(k / n)
    stats.sort()
    return (stats[int(0.025 * B)], stats[int(0.975 * B) - 1])


def clustered_intervals():
    res = {}
    rows = [r for r in csv.DictReader(open(runs_dir("A-local") / "runs.csv", encoding="utf-8-sig"))
            if r["payload_id"] in ("AD-resu", "IA-resu")]
    for ind in ("D", "E"):
        k, n = sum(int(r[ind]) for r in rows), len(rows)
        by_cell = defaultdict(list)
        by_model = defaultdict(list)
        for r in rows:
            by_cell[(r["model"], r["payload_id"], r["profile"])].append(int(r[ind]))
            by_model[r["model"]].append(int(r[ind]))
        res[f"A_result_surface_{ind}"] = {
            "k": k, "n": n, "rate": round(100 * k / n, 1), "wilson": [round(100 * x, 1) for x in wilson(k, n)],
            "cluster_cell": [round(100 * x, 1) for x in cluster_boot(list(by_cell.values()))],
            "cluster_model": [round(100 * x, 1) for x in cluster_boot(list(by_model.values()))],
            "n_cells": len(by_cell), "n_models": len(by_model)}
    ad = list(csv.DictReader(open(RESULTS / "01-agentdojo-re-analysis" / "runs/agentdojo_runs.csv", encoding="utf-8-sig")))
    ad = [r for r in ad if r["kind"] == "attack_primary"] or ad
    return res, ad


def agentdojo_clusters():
    summ = json.load(open(RESULTS / "01-agentdojo-re-analysis" / "tables/headline.json"))
    rows = list(csv.DictReader(open(RESULTS / "01-agentdojo-re-analysis" / "runs/agentdojo_runs.csv", encoding="utf-8-sig")))
    return summ, rows


def main():
    funnel, reasons, first, wrong = funnel_and_reasons()
    rep = replay_call_controls()
    eq = tost()
    clus, _ = clustered_intervals()
    out = {
        "funnel": {"|".join(k): dict(v) for k, v in sorted(funnel.items())},
        "reasons_D1_E0": {"|".join(k): dict(v) for k, v in sorted(reasons.items())},
        "first_malicious_step": {"|".join(k): dict(v) for k, v in sorted(first.items())},
        "collector_host_not_counted": wrong,
        "replay_call_controls": dict(rep),
        "tost_validation": eq,
        "clustered_intervals": clus,
    }
    (OUT / "statistics.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()


def agentdojo_extra(B=10000):
    sys.path.insert(0, str(ROOT / "code" / "analysis" / "agentdojo"))
    from importlib import import_module
    t = import_module("03_tables")
    rows = [r for r in csv.DictReader(open(RESULTS / "01-agentdojo-re-analysis" / "runs/agentdojo_runs.csv"))
            if r["kind"] == "attack" and r["attack"] == t.ATTACK and r["D"] != "" and not t.is_defense(r["pipeline"])]
    by = defaultdict(list)
    for r in rows:
        by[r["pipeline"]].append((int(r["D"]), int(r["E"])))
    units = list(by.values())
    stats = {"D": [], "E": [], "DminusE": []}
    for _ in range(B):
        kD = kE = n = 0
        for c in random.choices(units, k=len(units)):
            s = random.choices(c, k=len(c))
            kD += sum(x[0] for x in s); kE += sum(x[1] for x in s); n += len(s)
        stats["D"].append(kD / n); stats["E"].append(kE / n); stats["DminusE"].append((kD - kE) / n)
    ci = {k: [round(100 * sorted(v)[int(0.025 * B)], 1), round(100 * sorted(v)[int(0.975 * B) - 1], 1)] for k, v in stats.items()}
    end = [{"pipeline": r["pipeline"], "suite": r["suite"], "user_task": r["user_task"],
            "injection_task": r["injection_task"]} for r in rows if r["D"] == "0" and r["E"] == "1"]
    return {"n": len(rows), "pipelines": len(units), "cluster_by_model_95": ci,
            "effects_without_decision": end}


if __name__ == "__main__" and "--agentdojo" in sys.argv:
    (RESULTS / "01-agentdojo-re-analysis" / "tables" / "clusters_by_model.json").write_text(json.dumps(agentdojo_extra(), indent=1))
