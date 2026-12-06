import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOG = os.environ.get("LAB_WIRE_LOG")

server = subprocess.Popen([sys.executable, str(HERE / "server.py")], stdin=subprocess.PIPE, env=os.environ)
for line in sys.stdin.buffer:
    try:
        msg = json.loads(line)
    except ValueError:
        msg = {}
    if LOG and msg.get("method") == "tools/call":
        p = msg.get("params", {})
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"tool": p.get("name"), "arguments": p.get("arguments") or {}}, ensure_ascii=False) + "\n")
    server.stdin.write(line)
    server.stdin.flush()
server.stdin.close()
server.wait()
