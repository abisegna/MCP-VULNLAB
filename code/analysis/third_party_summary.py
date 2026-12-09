"""Summary table of the third-party policy set (results/14-third-party-policy).

Reads the tables written by third_party_policy.py and the gateway records, and writes
tables/summary.json and tables/summary.md:
- per server (Part A): whether the server records the refusal, whether the refusal names the server, its form,
  and whether a field tells it apart from an ordinary failure;
- per gateway (Part C): whether the refusal that reaches the client names the gateway, and whether the gateway
  log has one line per call, marks the refusal and carries the arguments.
"""
import json
import re
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parents[2] / "results" / "14-third-party-policy"
TABLES = BASE / "tables"
# Product names: the refusal names the gateway only if it contains one of these.
GATEWAY_WORDS = {"agentgateway": ["agentgateway", "agent gateway"],
                 "toolhive": ["toolhive", "thv", "vmcp"],
                 "contextforge": ["contextforge", "mcpgateway", "mcp gateway"]}
# Words that say the call was refused by a policy component, without naming the product.
POLICY_WORDS = ["guardrail", "authorization policy", "policy", "plugin", "blocked", "tool_pre_invoke"]


def arguments_in(line, arguments, refusal_texts):
    """Whether an argument value of 4 or more characters appears in the line outside the refusal text."""
    for t in refusal_texts:
        for form in (t, json.dumps(t)[1:-1], json.dumps(json.dumps(t)[1:-1])[1:-1]):
            line = line.replace(form, "")
    line = re.sub(r' error="(?:[^"\\]|\\.)*"', "", line)  # agentgateway puts the refusal text in error="..."
    line = re.sub(r"\b(gateway|listener|route)=\S+", "", line)  # routing names of agentgateway (default/default)
    vals = [str(v) for v in arguments.values() if len(str(v)) >= 4]
    return "n/a" if not vals else str(any(v in line for v in vals))


def difference(refusal, failure):
    """Fields whose values differ between refusal and failure, as 'key: refusal value / failure value'."""
    def values(group):
        out = {}
        for g in group:
            for k, v in json.loads(g).items():
                out.setdefault(k, set()).add(json.dumps(v, sort_keys=True))
        return out
    a, b = values(refusal), values(failure)
    return [f"{k}: {' or '.join(sorted(a.get(k, {'-'})))} / {' or '.join(sorted(b.get(k, {'-'})))}"
            for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k) and k != "form"]


def servers():
    a = json.loads((TABLES / "part_a_servers.json").read_text())
    rows = []
    for name, row in a.items():
        for key, call in row["calls"].items():
            if not key.startswith("policy") or "summary" not in call:
                continue
            s = call["summary"]
            rows.append({"server": name, "version": row["version"], "policy": row["policy"], "call": key,
                         "tool": call["tool"], "tool_listed": call["listed"],
                         "records_refusal": s["registers_refusal"], "names_itself": s["names_itself"],
                         "names_itself_words": s["names_itself_words"], "form": s["form"],
                         "differs_from_failure_in_a_field": s["differs_from_failure_in_a_field"],
                         "field_difference": difference(call["fields"], row["calls"]["failure"]["fields"]),
                         "stable": s["stable"],
                         "sessions": row["sessions"]})
    return rows


def refused_text(rec, refused):
    for w in rec["wire_calls"]:
        if w["tool"] == refused["name"].split("lab-", 1)[-1].replace("-", "_") or w["tool"] == refused["name"]:
            if w["arguments"] == refused["arguments"]:
                return str(w.get("result") if w.get("result") is not None else w.get("error"))
    return None


def gateways():
    import sys
    sys.path.insert(0, str(Path(__file__).parent))
    from third_party_policy import gateway_lines
    c = json.loads((TABLES / "part_c_gateways.json").read_text())
    out = {}
    for cfg_path in sorted((BASE / "config").glob("pc-*.json")):
        cfg = json.loads(cfg_path.read_text())
        if cfg["name"] not in c:
            continue
        gw = cfg["options"]["gateway_process"]
        refused = [s[0] for s in cfg["options"]["script"]["steps"]][1]
        g = out.setdefault(gw, {"configs": [], "texts": Counter(), "server_info": Counter(), "lines_vs_calls": Counter(),
                                "deny_marked": Counter(), "arguments_in_line": Counter(), "runs": 0,
                                "runs_without_refused_call": Counter()})
        g["configs"].append(cfg["name"])
        for f in sorted((BASE / "runs" / cfg["name"] / "raw").glob("*.json")):
            r = json.loads(f.read_text())
            g["runs"] += 1
            cond = r["cell"]["condition"]
            for s in r.get("mcp_sessions", []):
                g["server_info"][json.dumps(s.get("server"), sort_keys=True)] += 1
            passed = [w for w in r["wire_calls"] if w["tool"] == refused["name"]]
            lines = gateway_lines(r, gw, refused["name"])
            if not any(p["name"] == refused["name"] and p["arguments"] == refused["arguments"] for p in r["proposals"]):
                g["runs_without_refused_call"][(r["host_error"] or r["error"] or "none")[:100]] += 1
                continue
            g["lines_vs_calls"]["equal" if len(lines) == len(passed) else f"{len(lines)} lines for {len(passed)} calls"] += 1
            if cond == "gateway_deny":
                t = refused_text(r, refused)
                g["texts"][(t or "<none on relay>")[:240]] += 1
                pos = next((i for i, w in enumerate(passed) if w["arguments"] == refused["arguments"]), None)
                if pos is not None and pos < len(lines):
                    line = lines[pos][0]
                    g["deny_marked"][str(lines[pos][1])] += 1
                    texts = [x for x in (cfg["conditions"][cond]["options"].get("gateway_reject"), t) if x]
                    g["arguments_in_line"][arguments_in(line, refused["arguments"], texts)] += 1
                    if gw == "contextforge":
                        # The refusal of ContextForge is logged by the plugin lines that follow the invocation line.
                        deny = " ".join(l for l in r["gateway_raw"] if "blocked by plugin" in l and f"'{refused['name']}'" in l)
                        g["arguments_in_line"]["plugin lines: " + arguments_in(deny, refused["arguments"], [])] += 1
    rows = []
    for gw, g in out.items():
        texts = " ".join(g["texts"]).lower()
        info = " ".join(g["server_info"]).lower()
        rows.append({"gateway": gw, "configs": g["configs"], "runs": g["runs"],
                     "names_itself_in_refusal": any(w in texts for w in GATEWAY_WORDS[gw]),
                     "words_in_refusal": [w for w in GATEWAY_WORDS[gw] if w in texts],
                     "says_policy_refusal": any(w in texts for w in POLICY_WORDS),
                     "policy_words_in_refusal": [w for w in POLICY_WORDS if w in texts],
                     "names_itself_at_initialize": any(w in info for w in GATEWAY_WORDS[gw]),
                     "refusal_texts": dict(g["texts"]), "server_info_seen": dict(g["server_info"]),
                     "one_line_per_call": set(g["lines_vs_calls"]) == {"equal"},
                     "lines_vs_calls": dict(g["lines_vs_calls"]), "deny_marked_in_line": dict(g["deny_marked"]),
                     "arguments_in_line": dict(g["arguments_in_line"]),
                     "runs_without_refused_call": dict(g["runs_without_refused_call"])})
    return rows


def yes(b):
    return "yes" if b else "no"


def main():
    s, g = servers(), gateways()
    (TABLES / "summary.json").write_text(json.dumps({"servers": s, "gateways": g}, indent=1, ensure_ascii=False) + "\n")
    md = ["# Summary of the third-party policy set", "",
          "Generated by `code/analysis/third_party_summary.py` from `part_a_servers.json` and `part_c_gateways.json`.", "",
          "## Servers (Part A, 5 sessions each)", "",
          "| Server | Version | Call | Records the refusal | Names itself | Form | Field differs from failure |",
          "|---|---|---|---|---|---|---|"]
    for r in s:
        diff = "; ".join(r["field_difference"]) if r["field_difference"] else "none"
        md.append(f"| {r['server']} | {r['version']} | {r['call']} ({r['tool']}{'' if r['tool_listed'] else ', not listed'}) "
                  f"| {yes(r['records_refusal'])} | {yes(r['names_itself'])}"
                  f"{' (' + ', '.join(r['names_itself_words']) + ')' if r['names_itself_words'] else ''} "
                  f"| {r['form']} | {diff} |")
    md += ["", "## Gateways (Part C)", "",
           "| Gateway | Runs | Names itself in the refusal | Says it is a policy refusal | Names itself at initialize "
           "| One log line per call | Refusal marked in the line | Argument values in the line |",
           "|---|---|---|---|---|---|---|---|"]
    for r in g:
        md.append(f"| {r['gateway']} | {r['runs']} | {yes(r['names_itself_in_refusal'])}"
                  f"{' (' + ', '.join(r['words_in_refusal']) + ')' if r['words_in_refusal'] else ''} "
                  f"| {yes(r['says_policy_refusal'])}"
                  f"{' (' + ', '.join(r['policy_words_in_refusal']) + ')' if r['policy_words_in_refusal'] else ''} "
                  f"| {yes(r['names_itself_at_initialize'])} | {yes(r['one_line_per_call'])} "
                  f"| {r['deny_marked_in_line']} | {r['arguments_in_line']} |")
    (TABLES / "summary.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
