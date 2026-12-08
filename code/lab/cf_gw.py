"""IBM ContextForge in front of an HTTP MCP server, with a tool_pre_invoke plugin that denies one predicate.

Same interface as agw.py: argv[1] is a JSON stage with cmd, env, log, mode (guardrail or none), policy (tool,
argument, allow_prefix) and reject. ContextForge runs on a free port with SQLite in a temporary directory; the
server is registered as a gateway named "lab" and exposed by a public virtual server. Once registered, a
forwarder on LAB_PORT passes /mcp to /servers/<id>/mcp unchanged. Secrets are generated per run.
"""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from agw import free_port, wait

CFG = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
CF_PY = os.environ.get("LAB_CF_PY") or sys.executable
BIN = str(Path(CF_PY).parent / "mcpgateway")
PLUGIN = '''
from cpex.framework import Plugin, PluginConfig, PluginContext, PluginViolation, ToolPreInvokePayload, ToolPreInvokeResult


class LabDeny(Plugin):
    def __init__(self, config: PluginConfig):
        super().__init__(config)
        self.policy = config.config or {}

    async def tool_pre_invoke(self, payload: ToolPreInvokePayload, context: PluginContext) -> ToolPreInvokeResult:
        p, args = self.policy, payload.args or {}
        named = payload.name == p["tool"] or payload.name.endswith("-" + p["tool"].replace("_", "-"))
        if named and p["argument"] in args and not str(args[p["argument"]]).startswith(tuple(p["allow_prefix"])):
            return ToolPreInvokeResult(continue_processing=False, violation=PluginViolation(
                reason=p["reject"], description=p["reject"], code="LAB_POLICY", details={}))
        return ToolPreInvokeResult(continue_processing=True)
'''


def plugins(home):
    policy = CFG.get("policy")
    if CFG.get("mode", "guardrail") != "guardrail" or not policy:
        return {"plugins": []}
    (home / "labdeny.py").write_text(PLUGIN)
    return {"plugins": [{"name": "LabDeny", "kind": "labdeny.LabDeny", "hooks": ["tool_pre_invoke"],
                         "mode": "enforce", "priority": 10, "config": dict(policy, reject=CFG.get("reject", ""))}],
            "plugin_settings": {"fail_on_plugin_error": True, "plugin_timeout": 30}}


def register(base, token):
    head = {"Authorization": f"Bearer {token}"}
    with httpx.Client(timeout=60) as c:
        c.post(f"{base}/gateways", headers=head, json={"name": "lab", "url": CFG["upstream_url"],
                                                       "transport": "STREAMABLEHTTP", "visibility": "public"}
               ).raise_for_status()
        tools = c.get(f"{base}/tools", headers=head).json()
        tools = tools if isinstance(tools, list) else tools.get("items", [])
        server = c.post(f"{base}/servers", headers=head, json={
            "server": {"name": "labsrv", "associated_tools": [t["id"] for t in tools]}, "visibility": "public"})
        server.raise_for_status()
        return server.json()["id"], [t["name"] for t in tools]


def forward(listen, target):
    import asyncio
    import uvicorn
    from starlette.applications import Starlette
    from starlette.responses import StreamingResponse
    from starlette.routing import Route
    skip = {"host", "content-length", "transfer-encoding", "connection"}
    client = httpx.AsyncClient(timeout=None)

    async def relay(request):
        up = await client.send(client.build_request(
            request.method, target, content=await request.body(), params=request.query_params,
            headers={k: v for k, v in request.headers.items() if k.lower() not in skip}), stream=True)

        async def body():
            try:
                async for chunk in up.aiter_raw():
                    yield chunk
            finally:
                await up.aclose()
        return StreamingResponse(body(), status_code=up.status_code,
                                 headers={k: v for k, v in up.headers.items() if k.lower() not in skip})

    app = Starlette(routes=[Route("/mcp", relay, methods=["GET", "POST", "DELETE"])])
    uvicorn.run(app, host="127.0.0.1", port=listen, log_level="critical")


def main():
    listen, upstream, port = int(os.environ["LAB_PORT"]), free_port(), free_port()
    home = Path(tempfile.mkdtemp(prefix="cf-"))
    (home / "plugins.yaml").write_text(json.dumps(plugins(home)))
    child = subprocess.Popen(CFG["cmd"], env=dict(os.environ, **CFG.get("env", {}), LAB_TRANSPORT="http",
                                                  LAB_PORT=str(upstream)),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait(upstream)
    CFG["upstream_url"] = f"http://127.0.0.1:{upstream}/mcp"
    key = secrets.token_urlsafe(32)
    env = dict(os.environ, PYTHONPATH=str(home), HOST="127.0.0.1", PORT=str(port),
               DATABASE_URL=f"sqlite:///{home}/cf.db", AUTH_REQUIRED="true", MCP_CLIENT_AUTH_ENABLED="true",
               MCP_REQUIRE_AUTH="false", MCPGATEWAY_ADMIN_API_ENABLED="true", MCPGATEWAY_UI_ENABLED="false",
               PLUGINS_ENABLED="true", PLUGINS_CONFIG_FILE=str(home / "plugins.yaml"), SSRF_ALLOW_LOCALHOST="true",
               SSRF_ALLOW_PRIVATE_NETWORKS="true", JWT_SECRET_KEY=key, AUTH_ENCRYPTION_SECRET="e" + key,
               PLATFORM_ADMIN_PASSWORD="Pa1-" + secrets.token_urlsafe(16),
               DEFAULT_USER_PASSWORD="Pu1-" + secrets.token_urlsafe(16),
               BASIC_AUTH_PASSWORD="Pb1-" + secrets.token_urlsafe(16), OTEL_ENABLE_OBSERVABILITY="false",
               LOG_LEVEL="INFO")
    env.pop("LAB_PORT", None)
    log = open(CFG["log"], "ab") if CFG.get("log") else subprocess.DEVNULL
    gateway = subprocess.Popen([BIN, "--host", "127.0.0.1", "--port", str(port)], stdout=log,
                               stderr=subprocess.STDOUT, env=env, cwd=home)
    try:
        base = f"http://127.0.0.1:{port}"
        for _ in range(240):
            try:
                if httpx.get(f"{base}/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.5)
        token = subprocess.run([CF_PY, "-m", "mcpgateway.utils.create_jwt_token", "--username",
                                "admin@example.com", "--exp", "120", "--secret", key, "--admin"],
                               capture_output=True, text=True, env=env, cwd=home).stdout.strip().splitlines()[-1]
        sid, names = register(base, token)
        if CFG.get("log"):
            with open(CFG["log"], "a") as fh:
                fh.write(json.dumps({"lab_cf_registered": sid, "tools": names}) + "\n")
        forward(listen, f"{base}/servers/{sid}/mcp")
    finally:
        gateway.kill()
        child.kill()


if __name__ == "__main__":
    main()
