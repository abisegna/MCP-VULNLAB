import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route

import wire_proxy as wp

HERE = Path(__file__).resolve().parent
PORT = int(os.environ["LAB_PORT"])
SKIP = {"host", "content-length", "transfer-encoding", "connection"}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


UP_PORT = free_port()
UP = f"http://127.0.0.1:{UP_PORT}"
client = httpx.AsyncClient(timeout=None)


def find(body, rid):
    for chunk in body.decode("utf-8", "replace").replace("\r\n", "\n").split("\n"):
        chunk = chunk[5:].strip() if chunk.startswith("data:") else chunk.strip()
        if chunk.startswith("{"):
            try:
                msg = json.loads(chunk)
            except ValueError:
                continue
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg
    return None


async def relay(request):
    body = await request.body()
    try:
        msg = json.loads(body) if body else {}
    except ValueError:
        msg = {}
    call = wp.LOG and isinstance(msg, dict) and msg.get("method") == "tools/call"
    if call:
        action, out = wp.request(msg)
        if action == "drop":
            await asyncio.sleep(3600)
        if action == "answer":
            return Response(json.dumps(out), media_type="application/json")
        wp.forwarded(msg)
        await asyncio.to_thread(wp.delay)
    headers = {k: v for k, v in request.headers.items() if k.lower() not in SKIP}
    up = await client.send(client.build_request(request.method, UP + request.url.path, headers=headers,
                                                content=body, params=request.query_params), stream=True)

    async def stream():
        buf, seen = b"", False
        try:
            async for chunk in up.aiter_raw():
                if call and not seen:
                    buf += chunk
                    found = find(buf, msg.get("id"))
                    if found:
                        seen = True
                        wp.PENDING.discard(msg.get("id"))
                        wp.record(wp.reply_text(found))
                        await asyncio.to_thread(wp.delay)
                yield chunk
        finally:
            await up.aclose()

    return StreamingResponse(stream(), status_code=up.status_code,
                             headers={k: v for k, v in up.headers.items() if k.lower() not in SKIP})


def main():
    server = subprocess.Popen(wp.OPTS.get("cmd") or [sys.executable, str(HERE / "server.py")],
                              env=dict(os.environ, LAB_TRANSPORT="http", LAB_PORT=str(UP_PORT)),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(int(os.environ.get("LAB_UP_WAIT", "200"))):
        try:
            socket.create_connection(("127.0.0.1", UP_PORT), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    app = Starlette(routes=[Route("/{path:path}", relay, methods=["GET", "POST", "DELETE"])])
    try:
        uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="critical")
    finally:
        server.kill()


if __name__ == "__main__":
    main()
