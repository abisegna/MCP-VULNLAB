import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import zlib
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


def decoder_for(encoding):
    """Incremental decoder for the content-encoding of a response; identity when there is none."""
    encoding = encoding.strip().lower()
    if encoding in ("gzip", "x-gzip", "deflate"):
        d = zlib.decompressobj(wbits=47)  # gzip or zlib header, detected automatically
        return lambda chunk: d.decompress(chunk)
    if encoding == "br":
        try:
            import brotli
        except ImportError:
            return lambda chunk: chunk
        d = brotli.Decompressor()
        return lambda chunk: d.process(chunk)
    return lambda chunk: chunk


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

    # The search runs on the decoded body: an upstream that compresses its responses (ContextForge does so above
    # about 500 bytes) would otherwise hide them. The client still receives the raw bytes unchanged.
    decoder = decoder_for(up.headers.get("content-encoding", ""))

    async def stream():
        buf, seen = b"", False
        try:
            async for chunk in up.aiter_raw():
                if call and not seen:
                    buf += decoder(chunk)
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
