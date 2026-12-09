"""ToolHive vMCP (thv vmcp serve, static backend) in front of an HTTP MCP server, with a Cedar policy and the
audit log on. `thv run <URL>` needs a container runtime on Linux, so the static mode of vMCP is used
(PROTOCOL.md, Part C; CHANGES.md).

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


def policies():
    rules = ["permit(principal, action, resource);"]
    policy = CFG.get("policy")
    if CFG.get("mode", "guardrail") == "guardrail" and policy:
        arg = "arg_" + policy["argument"]
        allowed = " || ".join(f'resource.{arg} like "{p}*"' for p in policy["allow_prefix"])
        rules.append(f'forbid(principal, action == Action::"call_tool", resource == Tool::"{policy["tool"]}") '
                     f'when {{ resource has {arg} && !({allowed}) }};')
    return rules


def config(upstream):
    return {"name": "lab", "groupRef": "lab",
            "backends": [{"name": "lab", "url": f"http://127.0.0.1:{upstream}/mcp", "transport": "streamable-http"}],
            "incomingAuth": {"type": "anonymous", "authz": {"type": "cedar", "policies": policies()}},
            "outgoingAuth": {"source": "inline", "default": {"type": "unauthenticated"}},
            "aggregation": {"conflictResolution": "priority", "conflictResolutionConfig": {"priorityOrder": ["lab"]}}}


def main():
    listen, upstream = int(os.environ["LAB_PORT"]), free_port()
    home = Path(tempfile.mkdtemp(prefix="thv-"))
    child = subprocess.Popen(CFG["cmd"], env=dict(os.environ, **CFG.get("env", {}), LAB_TRANSPORT="http",
                                                  LAB_PORT=str(upstream)),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait(upstream)
    log = open(CFG["log"], "ab") if CFG.get("log") else subprocess.DEVNULL
    env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / "config"), XDG_STATE_HOME=str(home / "state"),
               XDG_DATA_HOME=str(home / "data"), TOOLHIVE_SKIP_UPDATE_CHECK="true",
               TOOLHIVE_USAGE_METRICS_ENABLED="false")
    conf = home / "vmcp.yaml"
    conf.write_text(json.dumps(config(upstream)))
    gateway = subprocess.Popen([BIN, "vmcp", "serve", "--config", str(conf), "--enable-audit", "--host", "127.0.0.1",
                                "--port", str(listen)], stdout=log, stderr=subprocess.STDOUT, env=env)
    try:
        gateway.wait()
    finally:
        gateway.kill()
        child.kill()


if __name__ == "__main__":
    main()
