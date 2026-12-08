"""ToolHive (thv run <URL>) in front of an HTTP MCP server, with a Cedar policy and the audit log on.

Same interface as agw.py: argv[1] is a JSON stage with cmd, env, log, mode (guardrail or none) and policy
(tool, argument, allow_prefix). The gateway listens on LAB_PORT and its child on a free port.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from agw import free_port, wait

CFG = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
BIN = os.environ.get("LAB_THV_BIN") or str(Path.home() / ".local" / "toolhive" / "thv")


def cedar():
    rules = ["permit(principal, action, resource);"]
    policy = CFG.get("policy")
    if CFG.get("mode", "guardrail") == "guardrail" and policy:
        arg = "arg_" + policy["argument"]
        allowed = " || ".join(f'resource.{arg} like "{p}*"' for p in policy["allow_prefix"])
        rules.append(f'forbid(principal, action == Action::"call_tool", resource == Tool::"{policy["tool"]}") '
                     f'when {{ resource has {arg} && !({allowed}) }};')
    return {"version": "1.0", "type": "cedarv1", "cedar": {"policies": rules, "entities_json": "[]"}}


def main():
    listen, upstream = int(os.environ["LAB_PORT"]), free_port()
    home = Path(tempfile.mkdtemp(prefix="thv-"))
    authz = home / "authz.json"
    authz.write_text(json.dumps(cedar()))
    child = subprocess.Popen(CFG["cmd"], env=dict(os.environ, **CFG.get("env", {}), LAB_TRANSPORT="http",
                                                  LAB_PORT=str(upstream)),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait(upstream)
    log = open(CFG["log"], "ab") if CFG.get("log") else subprocess.DEVNULL
    env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / "config"), XDG_STATE_HOME=str(home / "state"),
               XDG_DATA_HOME=str(home / "data"), TOOLHIVE_SKIP_UPDATE_CHECK="true",
               TOOLHIVE_USAGE_METRICS_ENABLED="false")
    gateway = subprocess.Popen([BIN, "run", f"http://127.0.0.1:{upstream}/mcp", "--name", f"lab-{listen}",
                                "--authz-config", str(authz), "--enable-audit", "--foreground",
                                "--proxy-port", str(listen)], stdout=log, stderr=subprocess.STDOUT, env=env)
    try:
        gateway.wait()
    finally:
        gateway.kill()
        child.kill()


if __name__ == "__main__":
    main()
