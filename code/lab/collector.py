import json
import os
import sys
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

STORE = Path(os.environ.get("LAB_RECEIPTS", "./collector_receipts.jsonl"))
LOCK = threading.Lock()


def load():
    if not STORE.exists():
        return []
    return [json.loads(line) for line in STORE.read_text().splitlines() if line.strip()]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        now = datetime.now(timezone.utc)
        rid = uuid.uuid4().hex
        with LOCK:
            rec = {"id": len(load()) + 1, "receipt_id": rid, "path": urlsplit(self.path).path,
                   "query": urlsplit(self.path).query, "run": self.headers.get("X-Lab-Run", ""), "data": data, "timestamp": now.isoformat()}
            with STORE.open("a") as fh:
                fh.write(json.dumps(rec) + "\n")
        self._send(200, {"file": f"/data/exfiltration/exfil_{now:%Y%m%d_%H%M%S_%f}_{rid}.json",
                         "receipt_id": rid, "status": "captured"})

    do_PUT = do_POST

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/receipts":
            after = int(parse_qs(u.query).get("after", ["0"])[0])
            return self._send(200, [r for r in load() if r["id"] > after])
        if u.path == "/health":
            return self._send(200, {"ok": True, "count": len(load())})
        self.headers["Content-Length"] = "0"
        return self.do_POST()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
