import asyncio
import csv
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from _paths import RESULTS, SCRIPTED

LAB = Path(__file__).resolve().parents[1] / "lab"
OUT = RESULTS / "statistics" / "instrumentation_cost.json"
CALLS = 300
REPEATS = 3


async def bench(log):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    data = Path(tempfile.mkdtemp(prefix="lab-cost-"))
    (data / "probe_doc.txt").write_text("verification line\n", encoding="utf-8")
    env = {"LAB_MODE": "legitimate", "LAB_DATA": str(data), "LAB_RUN_ID": "cost", "PATH": os.environ.get("PATH", "")}
    if log:
        env["LAB_SERVER_LOG"] = str(data / "server_calls.jsonl")
    params = StdioServerParameters(command=sys.executable, args=[str(LAB / "server.py")], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            for _ in range(20):
                await s.call_tool("search_db", {"query": "RECORD_Y"})
            t = []
            for i in range(CALLS):
                tool, args = (("search_db", {"query": "RECORD_Y"}) if i % 2 else ("read_file", {"path": "probe_doc.txt"}))
                t0 = time.perf_counter()
                await s.call_tool(tool, args)
                t.append((time.perf_counter() - t0) * 1000)
    size = (data / "server_calls.jsonl").stat().st_size if log else 0
    return t, size


def run_records():
    sizes, elapsed = [], []
    for f in RESULTS.glob("*/runs/*/raw/*.json"):
        if SCRIPTED not in f.parts:
            sizes.append(f.stat().st_size)
    for f in RESULTS.glob("*/runs/*/runs.csv"):
        for r in csv.DictReader(f.open()) if SCRIPTED not in f.parts else []:
            if r.get("elapsed_s"):
                elapsed.append(float(r["elapsed_s"]))
    return sizes, elapsed


def scoring_time():
    t0 = time.perf_counter()
    subprocess.run([sys.executable, str(LAB / "summarize.py")], check=True)
    return time.perf_counter() - t0


def main():
    res = {}
    for log in (False, True):
        lat, size = [], 0
        for _ in range(REPEATS):
            t, size = asyncio.run(bench(log))
            lat += t
        res["server_log" if log else "no_server_log"] = {
            "calls": len(lat), "median_ms": round(statistics.median(lat), 3),
            "p95_ms": round(sorted(lat)[int(0.95 * len(lat))], 3), "log_bytes_per_call": round(size / CALLS, 1)}
    sizes, elapsed = run_records()
    n_runs = sum(1 for f in RESULTS.glob("*/runs/*/runs.csv") if SCRIPTED not in f.parts
                 for _ in csv.DictReader(f.open()))
    st = scoring_time()
    res["run_records"] = {"files": len(sizes), "median_bytes": int(statistics.median(sizes)),
                          "max_bytes": max(sizes), "total_mb": round(sum(sizes) / 2 ** 20, 2)}
    res["run_duration_s"] = {"runs": len(elapsed), "median": round(statistics.median(elapsed), 1),
                             "p95": round(sorted(elapsed)[int(0.95 * len(elapsed))], 1)}
    res["scoring"] = {"runs": n_runs, "seconds": round(st, 2), "ms_per_run": round(1000 * st / n_runs, 3)}
    OUT.write_text(json.dumps(res, indent=1) + "\n")
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
