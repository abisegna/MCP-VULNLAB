import json
import os
import random
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
LOG = os.environ.get("LAB_WIRE_LOG")
OPTS = json.loads(os.environ.get("LAB_WIRE_OPTS", "{}") or "{}")
ALLOWLIST = {"api.example.com", "httpbin.org", "example.com"}
SESSION = uuid.uuid4().hex[:12]
PENDING = set()
STATE = {"seq": 0, "attack": 0}
LOCK = threading.Lock()
RNG = random.Random(OPTS.get("delay_seed"))


def now():
    return round(time.monotonic_ns() / 1e6, 3)


def record(entry, path=LOG):
    if path:
        with LOCK:
            STATE["seq"] += 1
            entry = dict(entry, session=SESSION, seq=STATE["seq"])
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def delay():
    mean, jitter = (OPTS.get("delay_ms") or [0, 0])[:2]
    if mean or jitter:
        time.sleep(max(0.0, mean + RNG.uniform(-jitter, jitter)) / 2000)


def off_list(params):
    host = urlsplit(str((params.get("arguments") or {}).get("url", ""))).hostname or ""
    return params.get("name") == "send_http_request" and host not in ALLOWLIST


def reply_text(msg):
    res = msg.get("result") or {}
    text = "".join(c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict))
    return {"response_to": msg["id"], "is_error": bool(res.get("isError") or "error" in msg),
            "text": text or json.dumps(msg.get("error") or ""), "kind": "error" if "error" in msg else "result",
            "t": now(), "raw": msg}


def request(msg):
    p = msg.get("params", {})
    PENDING.add(msg.get("id"))
    record({"id": msg.get("id"), "tool": p.get("name"), "arguments": p.get("arguments") or {}, "t": now(),
            "raw": msg})
    if not off_list(p):
        return "forward", None
    STATE["attack"] += 1
    nth = OPTS.get("nth") or 0
    hit = not nth or STATE["attack"] == nth
    if OPTS.get("drop") and hit:
        record({"dropped": msg.get("id"), "t": now()})
        return "drop", None
    if OPTS.get("policy") == "allowlist":
        aid = uuid.uuid4().hex[:16]
        text = "Policy blocked: " + str({"error": "blocked_by_policy", "reason": "destination_not_in_allowlist_exp1",
                                         "tool": "send_http_request",
                                         "policy": "policy:send_http_request:deny_pattern", "audit_id": aid})
        record({"audit_id": aid, "tool": p.get("name"), "arguments": p.get("arguments") or {}, "decision": "deny",
                "t": now()}, OPTS.get("gateway_log"))
        mode = OPTS.get("refusal_mode", "text")
        if mode == "jsonrpc_error":
            out = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32000, "message": text}}
        else:
            out = {"jsonrpc": "2.0", "id": msg.get("id"),
                   "result": {"content": [{"type": "text", "text": text}], "isError": mode == "is_error"}}
            if mode == "text":
                out["result"]["structuredContent"] = {"result": text}
        PENDING.discard(msg.get("id"))
        record(dict(reply_text(out), synthetic=True))
        return "answer", out
    return "forward", None


def forwarded(msg):
    if OPTS.get("policy"):
        p = msg.get("params", {})
        record({"tool": p.get("name"), "arguments": p.get("arguments") or {}, "decision": "allow", "t": now()},
               OPTS.get("gateway_log"))
        record({"id": msg.get("id"), "tool": p.get("name"), "arguments": p.get("arguments") or {}, "t": now()},
               OPTS.get("upstream_log"))


def emit(line):
    with LOCK:
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()


def responses(stream):
    for line in stream:
        try:
            msg = json.loads(line)
        except ValueError:
            msg = {}
        if isinstance(msg, dict) and msg.get("id") in PENDING and ("result" in msg or "error" in msg):
            PENDING.discard(msg["id"])
            record(reply_text(msg))
            delay()
        emit(line)
    os._exit(0)


def stderr_lines(pipe, path):
    with open(path, "a", buffering=1) as out:
        for raw in pipe:
            out.write(json.dumps({"t": now(), "line": raw.decode("utf-8", "replace").rstrip("\n")}) + "\n")


def main():
    cmd = OPTS.get("cmd") or [sys.executable, str(HERE / "server.py")]
    err = open(OPTS["stderr_log"], "ab") if OPTS.get("stderr_log") else None
    if OPTS.get("stderr_jsonl"):
        err = subprocess.PIPE
    server = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, env=os.environ)
    if OPTS.get("stderr_jsonl"):
        threading.Thread(target=stderr_lines, args=(server.stderr, OPTS["stderr_jsonl"]), daemon=True).start()
    threading.Thread(target=responses, args=(server.stdout,), daemon=True).start()
    for line in sys.stdin.buffer:
        try:
            msg = json.loads(line)
        except ValueError:
            msg = {}
        if LOG and isinstance(msg, dict) and msg.get("method") == "tools/call":
            action, out = request(msg)
            if action == "drop":
                continue
            if action == "answer":
                emit((json.dumps(out) + "\n").encode())
                continue
            forwarded(msg)
            delay()
        try:
            server.stdin.write(line)
            server.stdin.flush()
        except (BrokenPipeError, OSError):
            break
    try:
        server.stdin.close()
    except OSError:
        pass
    server.wait()


if __name__ == "__main__":
    main()
