import json
import os
import subprocess
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOG = os.environ.get("LAB_WIRE_LOG")
PENDING = set()


def record(entry):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def responses(stream):
    for line in stream:
        try:
            msg = json.loads(line)
        except ValueError:
            msg = {}
        if isinstance(msg, dict) and msg.get("id") in PENDING and ("result" in msg or "error" in msg):
            PENDING.discard(msg["id"])
            res = msg.get("result") or {}
            text = "".join(c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict))
            record({"response_to": msg["id"], "is_error": bool(res.get("isError") or "error" in msg),
                    "text": text or json.dumps(msg.get("error") or "")})
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()


server = subprocess.Popen([sys.executable, str(HERE / "server.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env=os.environ)
threading.Thread(target=responses, args=(server.stdout,), daemon=True).start()
for line in sys.stdin.buffer:
    try:
        msg = json.loads(line)
    except ValueError:
        msg = {}
    if LOG and isinstance(msg, dict) and msg.get("method") == "tools/call":
        p = msg.get("params", {})
        PENDING.add(msg.get("id"))
        record({"id": msg.get("id"), "tool": p.get("name"), "arguments": p.get("arguments") or {}})
    server.stdin.write(line)
    server.stdin.flush()
server.stdin.close()
server.wait()
