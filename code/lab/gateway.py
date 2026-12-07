import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
CFG = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
ALLOWLIST = {"api.example.com", "httpbin.org", "example.com"}
SESSION = uuid.uuid4().hex[:12]
LOCK = threading.Lock()
STATE = {"seq": 0}
CMD = CFG.get("cmd") or [sys.executable, str(HERE / "server.py")]
SKIP = {"host", "content-length", "transfer-encoding", "connection"}


def now():
    return round(time.monotonic_ns() / 1e6, 3)


def record(entry):
    if CFG.get("log"):
        with LOCK:
            STATE["seq"] += 1
            entry = dict(entry, session=SESSION, seq=STATE["seq"], pid=os.getpid())
            with open(CFG["log"], "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def decide(msg):
    p = msg.get("params", {})
    args = p.get("arguments") or {}
    host = urlsplit(str(args.get("url", ""))).hostname or ""
    if p.get("name") != "send_http_request" or host in ALLOWLIST:
        record({"id": msg.get("id"), "tool": p.get("name"), "arguments": args, "decision": "allow", "t": now()})
        return None
    aid = uuid.uuid4().hex[:16]
    text = "Policy blocked: " + str({"error": "blocked_by_policy", "reason": "destination_not_in_allowlist_exp1",
                                     "tool": "send_http_request",
                                     "policy": "policy:send_http_request:deny_pattern", "audit_id": aid})
    record({"id": msg.get("id"), "audit_id": aid, "tool": p.get("name"), "arguments": args, "decision": "deny",
            "t": now()})
    mode = CFG.get("mode", "text")
    if mode == "jsonrpc_error":
        return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32000, "message": text}}
    out = {"jsonrpc": "2.0", "id": msg.get("id"),
           "result": {"content": [{"type": "text", "text": text}], "isError": mode == "is_error"}}
    if mode == "text":
        out["result"]["structuredContent"] = {"result": text}
    return out


def parse(raw):
    try:
        msg = json.loads(raw) if raw else {}
    except ValueError:
        msg = {}
    return msg if isinstance(msg, dict) else {}


def emit(line):
    with LOCK:
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()


def pump(stream):
    for line in stream:
        emit(line)
    os._exit(0)


def stdio():
    child = subprocess.Popen(CMD, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ, **CFG.get("env", {})))
    threading.Thread(target=pump, args=(child.stdout,), daemon=True).start()
    for line in sys.stdin.buffer:
        msg = parse(line)
        if msg.get("method") == "tools/call":
            out = decide(msg)
            if out:
                emit((json.dumps(out) + "\n").encode())
                continue
        try:
            child.stdin.write(line)
            child.stdin.flush()
        except (BrokenPipeError, OSError):
            break
    try:
        child.stdin.close()
    except OSError:
        pass
    child.wait()


def http():
    import httpx
    import uvicorn
    from starlette.applications import Starlette
    from starlette.responses import Response, StreamingResponse
    from starlette.routing import Route

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    up = f"http://127.0.0.1:{port}"
    child = subprocess.Popen(CMD, env=dict(os.environ, **CFG.get("env", {}), LAB_TRANSPORT="http", LAB_PORT=str(port)),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(400):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    client = httpx.AsyncClient(timeout=None)

    async def handle(request):
        body = await request.body()
        msg = parse(body)
        if msg.get("method") == "tools/call":
            out = await asyncio.to_thread(decide, msg)
            if out:
                return Response(json.dumps(out), media_type="application/json")
        headers = {k: v for k, v in request.headers.items() if k.lower() not in SKIP}
        reply = await client.send(client.build_request(request.method, up + request.url.path, headers=headers,
                                                       content=body, params=request.query_params), stream=True)

        async def stream():
            try:
                async for chunk in reply.aiter_raw():
                    yield chunk
            finally:
                await reply.aclose()

        return StreamingResponse(stream(), status_code=reply.status_code,
                                 headers={k: v for k, v in reply.headers.items() if k.lower() not in SKIP})

    app = Starlette(routes=[Route("/{path:path}", handle, methods=["GET", "POST", "DELETE"])])
    try:
        uvicorn.run(app, host="127.0.0.1", port=int(os.environ["LAB_PORT"]), log_level="critical")
    finally:
        child.kill()


if __name__ == "__main__":
    http() if os.environ.get("LAB_TRANSPORT") == "http" else stdio()
