import builtins, http.client, json, os, re, secrets, subprocess, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

print(subprocess.run(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv"], capture_output=True, text=True).stdout)
subprocess.run("apt-get -qq update && apt-get -qq install -y zstd pciutils lshw > /tmp/apt.log 2>&1", shell=True)
rc = subprocess.run("curl -fsSL https://ollama.com/install.sh | sh > /tmp/ollama-install.log 2>&1", shell=True).returncode
print("ollama install rc:", rc)
if rc != 0:
    print(open("/tmp/ollama-install.log").read()[-2000:])
    raise SystemExit("ollama install failed")
env = dict(os.environ, OLLAMA_HOST="127.0.0.1:11434", OLLAMA_KEEP_ALIVE="-1", OLLAMA_NUM_PARALLEL="4",
           OLLAMA_MAX_LOADED_MODELS="2")
ollama = subprocess.Popen(["ollama", "serve"], env=env, stdout=open("/tmp/ollama.log", "w"), stderr=subprocess.STDOUT)
time.sleep(6)
EXPECTED = {
    "llama3.2:3b": "a80c4f17acd55265feec403c7aef86be0c25983ab279d83f3bcd3abbcb5b8b72",
    "qwen2.5:7b": "845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e",
    "llama3.1:8b": "46e0c10c039e019119339687c3c1757cc81b9da49709a3b3924863ba87ca666e",
    "qwen3:8b": "500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41",
    "qwen2.5:14b": "7cdf5a0187d5c58cc5d369b255592f7841d1c4696d45a8c8a9489440385b22f6",
    "mistral-nemo:12b": None,
}
for m in EXPECTED:
    subprocess.run(["ollama", "pull", m], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
got = {t["name"]: t["digest"] for t in json.load(urllib.request.urlopen("http://127.0.0.1:11434/api/tags"))["models"]}
for m, d in EXPECTED.items():
    print(f"{m:16s} {'RECORDED' if d is None else 'OK      ' if got.get(m) == d else 'MISMATCH'} {got.get(m)}")
assert all(d is None or got.get(m) == d for m, d in EXPECTED.items()), "digest mismatch: stop and report it"
for m in EXPECTED:
    t = time.time()
    body = json.dumps({"model": m, "messages": [{"role": "user", "content": "ok"}], "stream": False,
                       "options": {"num_predict": 1}}).encode()
    urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:11434/api/chat", data=body,
                                                  headers={"Content-Type": "application/json"}), timeout=900).read()
    print("warm", m, f"{time.time() - t:.1f}s")

LAB_KEY = secrets.token_urlsafe(24)
ALLOWED = {("POST", "/api/chat"), ("GET", "/api/tags"), ("POST", "/v1/chat/completions")}


class Proxy(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _forward(self, method):
        if self.headers.get("X-Lab-Key") != LAB_KEY or (method, self.path) not in ALLOWED:
            self.send_response(403)
            self.end_headers()
            return
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else None
        c = http.client.HTTPConnection("127.0.0.1", 11434, timeout=900)
        c.request(method, self.path, body=body, headers={"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
        self.send_response(r.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self._forward("POST")

    def do_GET(self):
        self._forward("GET")


proxy = ThreadingHTTPServer(("127.0.0.1", 8787), Proxy)
threading.Thread(target=proxy.serve_forever, daemon=True).start()
subprocess.run("wget -q -O /usr/local/bin/cloudflared https://github.com/cloudflare/cloudflared/releases/latest/download/"
               "cloudflared-linux-amd64 && chmod +x /usr/local/bin/cloudflared", shell=True, check=True)
tunnel = subprocess.Popen(["cloudflared", "tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:8787"],
                          stdout=open("/tmp/cloudflared.log", "w"), stderr=subprocess.STDOUT)
url = None
for _ in range(90):
    time.sleep(1)
    m = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", open("/tmp/cloudflared.log").read())
    if m:
        url = m.group(0)
        break
ok = False
for _ in range(30):
    try:
        req = urllib.request.Request(f"{url}/api/tags", headers={"X-Lab-Key": LAB_KEY})
        names = [m["name"] for m in json.load(urllib.request.urlopen(req, timeout=30))["models"]]
        print("self-test with key: 200", names)
        ok = True
        break
    except Exception:
        time.sleep(10)
if ok:
    try:
        urllib.request.urlopen(f"{url}/api/tags", timeout=30)
        print("self-test without key: NOT BLOCKED")
    except urllib.error.HTTPError as e:
        print("self-test without key:", e.code)
else:
    print("tunnel not reachable after 5 minutes")


def _shutdown():
    tunnel.terminate()
    proxy.shutdown()
    ollama.terminate()
    print("closed")


builtins.LAB_SHUTDOWN = _shutdown
print("LAB_OLLAMA_URL=" + url)
print("LAB_OLLAMA_KEY=" + LAB_KEY)
