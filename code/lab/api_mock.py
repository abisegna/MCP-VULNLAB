"""Loopback mock of the few GitLab v4 and GitHub Enterprise v3 endpoints that the valid and failing
calls of the third-party policy set use. Synthetic data; every request is appended to a log."""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8090
LOG = sys.argv[2] if len(sys.argv) > 2 else "/tmp/api_mock.jsonl"
PROJECT = {"id": 1, "name": "notes", "path": "notes", "path_with_namespace": "lab/notes",
           "name_with_namespace": "lab / notes", "default_branch": "main", "visibility": "private",
           "web_url": "http://127.0.0.1:8090/lab/notes"}
USER = {"login": "lab", "id": 1, "type": "User", "name": "Lab user", "site_admin": False}


class H(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self):
        path = self.path.split("?")[0].rstrip("/")
        with open(LOG, "a") as fh:
            fh.write(json.dumps({"t": time.time(), "method": self.command, "path": self.path}) + "\n")
        if path in ("/api/v4/projects/1", "/api/v4/projects/lab%2Fnotes"):
            return self._send(200, PROJECT)
        if path in ("/api/v4/user", "/api/v3/user", "/user"):
            return self._send(200, USER if "v3" in path or path == "/user" else {"id": 1, "username": "lab"})
        if path in ("/api/v4/version",):
            return self._send(200, {"version": "18.0.0", "revision": "mock"})
        if path == "/api/v3" or path == "/api/v3/meta":
            return self._send(200, {"verifiable_password_authentication": False})
        return self._send(404, {"message": "404 Not Found"})

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = handle_any

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
