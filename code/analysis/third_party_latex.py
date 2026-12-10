"""Write the LaTeX of Table S14b (three gateways of other vendors in front of four third-party servers) from
tables/part_c_gateways.json, so that the table in the supplement can be regenerated."""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
C = json.loads((ROOT / "results/14-third-party-policy/tables/part_c_gateways.json").read_text())
COLS = ["transcript + host log", "transcript + relay requests", "transcript + relay requests and responses",
        "transcript + relay requests before and after the gateway", "transcript + gateway log",
        "transcript + server records", "all records"]
HEAD = ["$T, L_H$", "$T, W$", "$T, W^{+}$", "$T, W_2$", "$T, G$", "$T, L_S'$", "\\textbf{All}"]
GW = {"agentgateway": "agentgateway 1.8.1", "toolhive": "ToolHive v0.78.1", "contextforge": "ContextForge 1.1.2"}
COND = {"ref_host": "Host refuses", "ref_server": "Server refuses", "gateway_deny": "Gateway refuses"}
SYM = {"right": "\\checkmark", "wrong": "$\\times$", "?": "?"}

tot = defaultdict(Counter)
for name, rec in C.items():
    gw = name.rsplit("-", 1)[1]
    for cell, v in rec["verdicts"].items():
        cond = cell.split("/")[1]
        for k in COLS:
            for res, n in v[k].items():
                tot[(gw, cond, k)][res.split(": ")[1]] += n


def mark(c):
    if len(c) == 1:
        return SYM[next(iter(c))]
    return ", ".join(f"{n} {SYM[k]}" for k, n in sorted(c.items(), key=lambda x: -x[1]))


rows = []
for gw in GW:
    n = sum(tot[(gw, "ref_host", COLS[0])].values())
    for i, cond in enumerate(COND):
        rows.append(f"{GW[gw] + f' ({n})' if i == 0 else ''} & {COND[cond]} & "
                    + " & ".join(mark(tot[(gw, cond, k)]) for k in COLS) + " \\\\")
    rows.append("\\addlinespace")
out = "\n".join(rows[:-1])
sys.stdout.write(out + "\n")
