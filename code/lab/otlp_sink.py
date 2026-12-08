"""Local OTLP/HTTP receiver: writes one JSON line per POST (path, content type, size, body as base64)."""
import base64
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OUT = sys.argv[2] if len(sys.argv) > 2 else "/tmp/otlp_sink.jsonl"


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        with open(OUT, "a") as fh:
            fh.write(json.dumps({"t": round(time.monotonic_ns() / 1e6, 3), "wall": time.time(), "path": self.path,
                                 "content_type": self.headers.get("content-type"),
                                 "service": self.headers.get("user-agent"), "bytes": len(body),
                                 "body_b64": base64.b64encode(body).decode()}) + "\n")
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
