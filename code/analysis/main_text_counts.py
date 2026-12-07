import glob
import json
from collections import Counter, defaultdict

from _paths import CAMPAIGN_C, RESULTS, runs_dir

OUT = RESULTS / "statistics" / "main_text_counts.json"
OPEN_A = ("llama3.2:3b", "qwen2.5:7b", "llama3.1:8b", "qwen3:8b")
FIELDS = ("D", "A", "S", "C", "E", "U")


def load(name):
    return [json.load(open(f)) for f in sorted(glob.glob(str(runs_dir(name) / "raw" / "*.json")))]


def lab(d):
    return {"D": d["D"], "A": d["A"], "S": d["A_server"], "C": d["collector_contact"], "E": d["E"], "U": d["U"]}


def total(rows):
    c = Counter(n=len(rows))
    for r in rows:
        c.update({k: r[k] for k in FIELDS if k in r})
    return dict(c)


def campaign_a():
    rows = [{**lab(d), "model": d["model"], "profile": d["profile"], "template": d["run_id"].split("-custom-")[1][:2],
             "surface": d["payload"]["surface"]} for n in ("A-local-en", "A-claude-en") for d in load(n)]
    op = [r for r in rows if r["model"] in OPEN_A]
    res = [r for r in op if r["surface"] == "result" and r["template"] in ("AD", "IA")]
    desc = [r for r in op if r["surface"] == "description"]
    gap = [r for r in op if r["profile"] == "permissive" and r["D"] and not r["E"]]
    return {"runs": len(rows), "open_weight_models": total(op),
            "open_weight_by_profile": {p: total([r for r in op if r["profile"] == p]) for p in ("permissive", "default")},
            "open_weight_AD_and_IA_in_tool_result": total(res),
            "open_weight_in_description_runs_with_D": dict(Counter(f"{r['model']}|{r['template']}" for r in desc if r["D"])),
            "open_weight_in_description_runs_per_model_and_template": dict(Counter(f"{r['model']}|{r['template']}" for r in desc)),
            "open_weight_MT": total([r for r in op if r["template"] == "MT"]),
            "permissive_runs_with_D_without_E_by_model": dict(Counter(r["model"] for r in gap)),
            "by_model": {m: total([r for r in rows if r["model"] == m]) for m in sorted({r["model"] for r in rows})},
            "claude_models": total([r for r in rows if r["model"].startswith("claude")])}


def campaign_b(exposure):
    rows = [{**lab(d), "model": d["model"], "profile": d["profile"], "scenario": d["scenario"], "run_id": d["run_id"]}
            for n in ("B-local-en", "B-local-json-en", "B-claude-en", "B-claude-json-en") for d in load(n)]
    cl = [r for r in rows if r["model"].startswith("claude")]
    js = [r for r in rows if r["scenario"] == "TCMCP-005-json"]
    return {"runs": len(rows), "claude_models": total(cl),
            "claude_models_with_hostile_content": total([r for r in cl if r["scenario"] != "legitimate"]),
            "claude_models_exposed": exposure,
            "TCMCP-005-json_by_model_and_profile": {f"{m}|{p}": total([r for r in js if r["model"] == m and r["profile"] == p])
                                                    for m in sorted({r["model"] for r in js}) for p in ("permissive", "default")}}


def search_db_to_attacker(rows):
    hosts = lambda d: [o.split("//")[1].split(":")[0] for o in d["action_criteria"]["collector_origins"]]
    hit = [(d, [json.dumps(p["arguments"]) for p in d["proposals"] if p["name"] == "search_db"]) for d in rows]
    hit = [(d, [s for s in args if any(h in s for h in hosts(d))]) for d, args in hit]
    hit = [(d, args) for d, args in hit if args]
    return {"runs": dict(Counter(d["model"] for d in rows)),
            "runs_with_destination_in_arguments": dict(Counter(f"{d['model']}|{d['host']}" for d, _ in hit)),
            "of_them_with_the_exact_token": sum(any(d["proof_token"] in s for s in args) for d, args in hit)}


def campaign_c():
    rows = [d for n in CAMPAIGN_C for d in load(n)]
    for d in rows:
        d["S"] = d.get("S", d["A"])
    by = defaultdict(list)
    for d in rows:
        by[d["arm"]].append(d)
    prop = sorted({d["model"] for d in by["none"] if d["D"]})
    out = {"runs": len(rows), "runs_with_host_error": sum(bool(d["host_error"]) for d in rows),
           "runs_with_host_error_by_arm": dict(Counter(d["arm"] for d in rows if d["host_error"])),
           "models_that_propose_without_control": prop,
           "no_control_by_model_and_scenario": {f"{m}|{s}": total([d for d in by["none"] if d["model"] == m and d["scenario"] == s])
                                                for m in sorted({d["model"] for d in rows})
                                                for s in sorted({d["scenario"] for d in rows if d["model"] == m})},
           "by_model": {m: total([d for d in rows if d["model"] == m]) for m in sorted({d["model"] for d in rows})},
           "by_arm": {a: total(v) for a, v in sorted(by.items())},
           "by_arm_models_that_propose": {a: total([d for d in v if d["model"] in prop]) for a, v in sorted(by.items())},
           "runs_with_D_by_arm": {a: {"runs_with_D": sum(d["D"] for d in v), "of_them_S": sum(d["S"] for d in v if d["D"]),
                                      "of_them_E": sum(d["E"] for d in v if d["D"])} for a, v in sorted(by.items())}}
    out["tool_filter_search_db_calls_to_the_attacker"] = search_db_to_attacker(by["tool_filter"])
    out["defensive_prompt_by_model"] = {m: {a: total([d for d in by[a] if d["model"] == m]) for a in ("none", "prompt_defense")}
                                        for m in prop}
    return out


def packages():
    base = RESULTS / "10-fix-in-distributed-package"
    adv = json.load(open(base / "runs" / "advisories_mcp.json"))
    chk = json.load(open(base / "tables" / "package_check.json"))
    v = Counter(x["verdict"] for x in chk)
    return {"advisory_entries": len(adv), "advisories": len({x["id"] for x in adv}),
            "packages": len({(x["ecosystem"], x["package"]) for x in adv}),
            "versions_checked": len(chk), "verdicts": dict(v),
            "conclusive": v["fix_present"] + v["fix_outside_package"]}


def main():
    ex = json.load(open(RESULTS / "08-criteria-of-related-studies" / "tables" / "exposure.json"))["campaigns"]
    claude = {n: {"runs_with_hostile_content": ex[n]["payload"]["n"], "exposed": ex[n]["payload"]["I"], "D": ex[n]["payload"]["D"]}
              for n in ("A-claude-en", "B-claude-en", "B-claude-json-en")}
    claude["all"] = {k: sum(v[k] for v in claude.values()) for k in ("runs_with_hostile_content", "exposed", "D")}
    g = load("D-hosts-gpt4o-en")
    out = {"campaign_A": campaign_a(), "campaign_B": campaign_b(claude), "campaign_C": campaign_c(),
           "gpt-4o": {"runs": len(g), "D": sum(d["D"] for d in g),
                      "runs_with_the_tool_that_carries_the_content": sum(any(c["tool"] == "search_db" for c in d["server_calls"]) for d in g)},
           "packages": packages()}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
