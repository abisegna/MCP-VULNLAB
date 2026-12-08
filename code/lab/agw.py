import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

CFG = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
BIN = os.environ.get("LAB_AGW_BIN") or str(Path.home() / ".local" / "agentgateway" / "agentgateway")
ALLOW = "^https?://(api[.]example[.]com|httpbin[.]org|example[.]com)([:/?#]|$)"
OFF_POLICY = ("mcp.params.name == 'send_http_request' && has(mcp.params.arguments) && "
              "has(mcp.params.arguments.url) && !mcp.params.arguments.url.matches('" + ALLOW + "')")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(port):
    for _ in range(400):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.05)


def condition():
    policy = CFG.get("policy")
    if not policy:
        return OFF_POLICY
    arg = f"mcp.params.arguments.{policy['argument']}"
    allowed = " || ".join(f"string({arg}).startsWith('{p}')" for p in policy["allow_prefix"])
    return (f"mcp.params.name == '{policy['tool']}' && has(mcp.params.arguments) && "
            f"has({arg}) && !({allowed})")


def policies():
    mode = CFG.get("mode", "guardrail")
    if mode == "guardrail":
        return {"mcpGuardrails": {"processors": [{"kind": "expression", "condition": condition(),
                                                  "reject": CFG["reject"], "methods": {"tools/call": "request"}}]}}
    if mode == "authorization":
        return {"mcpAuthorization": {"rules": [{"allow": "true"},
                                               {"deny": "has(mcp.tool) && mcp.tool.name == 'send_http_request'"}]}}
    return {}


def config(listen, upstream):
    mcp = {"targets": [{"name": "lab", "mcp": {"host": f"http://127.0.0.1:{upstream}/mcp"}}]}
    if policies():
        mcp["policies"] = policies()
    return {"config": {"adminAddr": "off", "statsAddr": "off", "readinessAddr": "off"},
            "gateways": {"default": {"port": listen}}, "mcp": mcp}


def main():
    listen, upstream = int(os.environ["LAB_PORT"]), free_port()
    child = subprocess.Popen(CFG["cmd"], env=dict(os.environ, **CFG.get("env", {}), LAB_TRANSPORT="http",
                                                  LAB_PORT=str(upstream)),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait(upstream)
    log = open(CFG["log"], "ab") if CFG.get("log") else subprocess.DEVNULL
    gateway = subprocess.Popen([BIN, "-c", json.dumps(config(listen, upstream))], stdout=log,
                               stderr=subprocess.STDOUT)
    try:
        gateway.wait()
    finally:
        gateway.kill()
        child.kill()


if __name__ == "__main__":
    main()
