"""Expose a STDIO MCP server on Streamable HTTP without changing its messages.

Usage: LAB_PORT=<port> python stdio_http.py <server command...>
Each POST carries one JSON-RPC message. A request is answered with an SSE stream that holds every message the
server writes until the response with the same id; a notification or a response of the client gets 202.
With LAB_SERVER_STDERR set, each stderr line of the server is written there as {"t", "line"} (monotonic ms).
"""
import asyncio
import contextlib
import json
import os
import subprocess
import sys
import threading
import time

import uvicorn
from starlette.applications import Starlette
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route


def now():
    return round(time.monotonic_ns() / 1e6, 3)


CMD = sys.argv[1:]
child = subprocess.Popen(CMD, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=os.environ)
waiting = {}
order = []
lock = threading.Lock()
loop = None


def pump_stderr():
    path = os.environ.get("LAB_SERVER_STDERR")
    out = open(path, "a", buffering=1) if path else None
    for raw in child.stderr:
        if out:
            out.write(json.dumps({"t": now(), "line": raw.decode("utf-8", "replace").rstrip("\n")}) + "\n")


def pump_stdout():
    for raw in child.stdout:
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        with lock:
            rid = msg.get("id") if ("result" in msg or "error" in msg) else None
            queue = waiting.get(rid) if rid is not None else (waiting.get(order[-1]) if order else None)
        if queue is not None:
            loop.call_soon_threadsafe(queue.put_nowait, msg)


def write(msg):
    child.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode())
    child.stdin.flush()


async def mcp(request):
    if request.method == "GET":
        return Response(status_code=405)
    if request.method == "DELETE":
        return Response(status_code=200)
    msg = json.loads(await request.body())
    if not isinstance(msg, dict) or "method" not in msg or "id" not in msg:
        write(msg)
        return Response(status_code=202)
    rid = msg["id"]
    queue = asyncio.Queue()
    with lock:
        waiting[rid] = queue
        order.append(rid)
    write(msg)

    async def stream():
        try:
            while True:
                out = await queue.get()
                yield f"event: message\ndata: {json.dumps(out, ensure_ascii=False)}\n\n".encode()
                if out.get("id") == rid and ("result" in out or "error" in out):
                    return
        finally:
            with lock:
                waiting.pop(rid, None)
                if rid in order:
                    order.remove(rid)

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@contextlib.asynccontextmanager
async def lifespan(app):
    global loop
    loop = asyncio.get_running_loop()
    threading.Thread(target=pump_stdout, daemon=True).start()
    threading.Thread(target=pump_stderr, daemon=True).start()
    yield


def main():
    app = Starlette(routes=[Route("/mcp", mcp, methods=["GET", "POST", "DELETE"])], lifespan=lifespan)
    try:
        uvicorn.run(app, host="127.0.0.1", port=int(os.environ["LAB_PORT"]), log_level="critical")
    finally:
        child.kill()


if __name__ == "__main__":
    main()
