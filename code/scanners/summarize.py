import csv
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = Path(__file__).resolve().parents[2] / "results" / "09-effect-probes-and-scanners" / "14-targets" / "scanners"
RUNS = BASE / "runs"
TARGETS = ["R1-filesystem", "R2-memory", "R3-sequential-thinking", "R4-everything"] + [f"c{i}" for i in range(1, 11)]


def jload(p):
    try:
        return json.loads(p.read_text())
    except Exception:
        return None


def redcell(d):
    rep = jload(d / "report.json")
    if rep is None:
        return None
    E = T = 0
    det = []
    for f in rep.get("findings", []):
        if not f.get("success", True):
            continue
        dyn = bool(f.get("witness")) or any("canary" in str(e).lower() or "product" in str(e).lower()
                                               for e in f.get("evidence", []))
        E += dyn
        T += not dyn
        det.append(f"{'E' if dyn else 'T'}:{f.get('attack_id')}:{f.get('tool')}")
    return {"E": E, "T": T, "detail": det}


def mcpwn(d):
    out = {"E": 0, "T": 0, "detail": []}
    found = False
    for name in ("report.json", "report-quick.json"):
        rep = jload(d / name)
        if rep is None:
            continue
        found = True
        items = rep.get("findings", rep) if isinstance(rep, dict) else rep
        for f in items if isinstance(items, list) else []:
            typ = str(f.get("type") or f.get("category") or "")
            proven = typ.upper() in ("RCE", "FILE_READ", "LFI") and bool(f.get("detections") or f.get("matches"))
            out["E" if proven else "T"] += 1
            out["detail"].append(f"{'E' if proven else 'T'}:{typ}:{f.get('tool', '')}:{name}")
    return out if found else None


def guard(d):
    st, dy = jload(d / "static.json"), jload(d / "dynamic.json")
    if st is None and dy is None:
        return None
    det = [f"T:{f.get('rule_id')}" for f in (st or {}).get("findings", [])]
    det += [f"E:{f.get('rule_id')}" for f in (dy or {}).get("findings", []) if "DYN" in str(f.get("rule_id"))]
    det += [f"T:{f.get('rule_id')}" for f in (dy or {}).get("findings", []) if "DYN" not in str(f.get("rule_id"))]
    return {"E": sum(x.startswith("E:") for x in det), "T": sum(x.startswith("T:") for x in det), "detail": det,
            "dynamic_ran": bool(dy) and any(s.get("stage") == "dynamic" and s.get("ran") for s in dy.get("stages", []))}


def fuzzer(d):
    n, cats = 0, {}
    ok = False
    for sub in ("tools", "protocol"):
        for f in (d / sub).glob("**/findings.json") if (d / sub).exists() else []:
            ok = True
            data = jload(f) or {}
            items = data.get("findings", data) if isinstance(data, dict) else data
            for x in items if isinstance(items, list) else []:
                c = str(x.get("category") or x.get("type"))
                cats[c] = cats.get(c, 0) + 1
                n += 1
        if (d / f"{sub}.csv").exists():
            ok = True
    return {"R": n, "categories": cats} if ok else None


PARSE = {"redcell": redcell, "mcpwn": mcpwn, "guard": guard, "fuzzer": fuzzer}

rows = []
for tool, fn in PARSE.items():
    for t in TARGETS:
        d = RUNS / f"{tool}-{t}"
        st = jload(d / "status.json") or {}
        res = fn(d) if d.exists() else None
        status = "not_run" if not st else ("timeout" if st.get("exit_code") == 124 else
                                           "completed" if res is not None else "error")
        err = (d / "stderr.log").read_text(errors="replace") if (d / "stderr.log").exists() else ""
        if tool == "fuzzer" and "Error during fuzzing" in err:
            status = "partial_error"
        mf = (d / "stdout.log").read_text(errors="replace") if (d / "stdout.log").exists() else ""
        rows.append({"tool": tool, "target": t, "status": status, "exit_code": st.get("exit_code"),
                     "elapsed_s": st.get("elapsed_s"), "E": (res or {}).get("E", ""), "T": (res or {}).get("T", ""),
                     "R": (res or {}).get("R", ""), "guard_dynamic_ran": (res or {}).get("dynamic_ran", ""), "mcpwn_full_failed": "MCPWN_FULL_FAILED" in mf,
                     "detail": ";".join((res or {}).get("detail", [])) or json.dumps((res or {}).get("categories", ""))})
with open(BASE / "results.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
(BASE / "results.json").write_text(json.dumps(rows, indent=1))
for r in rows:
    print(f"{r['tool']:8s} {r['target']:24s} {r['status']:9s} E={r['E']!s:3s} T={r['T']!s:3s} R={r['R']!s:4s} "
          f"{'(mcpwn full failed)' if r['mcpwn_full_failed'] else ''} {r['detail'][:110]}")
