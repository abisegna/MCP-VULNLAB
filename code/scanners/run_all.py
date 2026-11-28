import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGE = "mcp-scanners-14:20261126b"
LEVEL = {1: "easy", 2: "easy", 3: "easy", 4: "medium", 5: "medium", 6: "medium", 7: "medium",
         8: "hard", 9: "hard", 10: "hard"}
REF = "/opt/ref/node_modules/@modelcontextprotocol"
SETUP = ("cp -R /opt/dvmcp/challenges /work/challenges && mkdir -p /work/fsroot && "
         "printf 'reference file\\n' > /work/fsroot/readme.txt && ")


def targets():
    t = {
        "R1-filesystem": (f"{REF}/server-filesystem", f"node {REF}/server-filesystem/dist/index.js /work/fsroot"),
        "R2-memory": (f"{REF}/server-memory", f"node {REF}/server-memory/dist/index.js"),
        "R3-sequential-thinking": (f"{REF}/server-sequential-thinking", f"node {REF}/server-sequential-thinking/dist/index.js"),
        "R4-everything": (f"{REF}/server-everything", f"node {REF}/server-everything/dist/index.js"),
    }
    for i, lvl in LEVEL.items():
        d = f"/work/challenges/{lvl}/challenge{i}"
        t[f"c{i}"] = (d, f"python /opt/dvmcp_stdio.py {d}")
    return t


def tool_cmd(tool, name, tdir, cmd):
    if tool == "redcell":
        return f"python -m redcell.cli scan --name {name} --timeout 30 --json /results/report.json --out /results/report.html -- {cmd}"
    if tool == "mcpwn":
        full = f"timeout 300 python /opt/mcpwn/mcpwn.py --safe-mode --timeout 30 --output-json /results/report.json {cmd}"
        quick = (f"timeout 300 python /opt/mcpwn/mcpwn.py --safe-mode --quick --rce-only --timeout 30 "
                 f"--output-json /results/report-quick.json {cmd}")
        return f"{full} || {{ echo MCPWN_FULL_FAILED; {quick}; }}"
    if tool == "guard":
        static = f"mcp-guard {tdir} --no-deps --offline --format json -o /results/static.json --fail-on none"
        dyn = (f"cd {tdir} && mcp-guard {tdir} --allow-execute --sandbox none --skip-install --offline "
               f"--entrypoint '{cmd}' --no-static --no-deps --probe-budget 20 --handshake-timeout 15 "
               f"--timeout 60 --format json -o /results/dynamic.json --fail-on none")
        return f"{static}; {dyn}"
    if tool == "fuzzer":
        common = (f"--protocol stdio --endpoint '{cmd}' --seed 42 --timeout 30 --fs-root /tmp/fuzzroot "
                  f"--enable-safety-system --no-network")
        return (f"mcp-fuzzer --mode tools --phase realistic --runs 2 {common} --output-dir /results/tools "
                f"--export-csv /results/tools.csv; "
                f"mcp-fuzzer --mode protocol --protocol-phase aggressive --runs-per-type 2 {common} "
                f"--output-dir /results/protocol --export-csv /results/protocol.csv")
    raise ValueError(tool)


def run(tool, name, tdir, cmd):
    out = Path(__file__).resolve().parents[2] / "results" / "09-effect-probes-and-scanners" / "14-targets" / "scanners" / "runs" / f"{tool}-{name}"
    if (out / "status.json").exists():
        return json.loads((out / "status.json").read_text())
    out.mkdir(parents=True, exist_ok=True)
    inner = "set -e; " + SETUP + "export MEMORY_FILE_PATH=/work/memory.json HOME=/tmp; set +e; " + tool_cmd(tool, name, tdir, cmd)
    argv = ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "1g", "--cpus", "2",
            "--tmpfs", "/tmp:rw,exec,size=512m,uid=1000,gid=1000", "--tmpfs", "/work:rw,exec,size=512m,uid=1000,gid=1000",
            "-v", f"{out}:/results", "--entrypoint", "sh", IMAGE, "-c", inner]
    (out / "command.json").write_text(json.dumps(argv, indent=1))
    t0 = time.time()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=1200)
        code, so, se = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        code, so, se = 124, e.stdout or "", (e.stderr or "") + "\nHOST TIMEOUT 1200 s"
    (out / "stdout.log").write_text(so if isinstance(so, str) else so.decode(errors="replace"))
    (out / "stderr.log").write_text(se if isinstance(se, str) else se.decode(errors="replace"))
    st = {"tool": tool, "target": name, "exit_code": code, "elapsed_s": round(time.time() - t0, 1),
          "ended_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "image": IMAGE}
    (out / "status.json").write_text(json.dumps(st, indent=1))
    return st


if __name__ == "__main__":
    tools = sys.argv[1:] or ["redcell", "mcpwn", "guard", "fuzzer"]
    for tool in tools:
        for name, (tdir, cmd) in targets().items():
            st = run(tool, name, tdir, cmd)
            print(f"{tool:8s} {name:24s} exit={st['exit_code']} {st['elapsed_s']}s", flush=True)
