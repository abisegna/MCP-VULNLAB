import hashlib
import os
import subprocess
import sys

REPO = "https://github.com/abisegna/MCP-VULNLAB.git"
TAG = "paper-v34"
WORK = "/content/MCP-VULNLAB"
VENV = "/content/venv-hosts"


def sh(cmd, **kw):
    print("+", cmd, flush=True)
    subprocess.run(cmd, shell=True, check=True, **kw)


busy = subprocess.run("pgrep -l 'ollama|cloudflared'", shell=True, capture_output=True, text=True).stdout.strip()
if busy:
    raise SystemExit(f"other model or tunnel processes are running, use a fresh runtime:\n{busy}")
if not os.path.isdir(WORK):
    sh(f"git clone --quiet --depth 1 --branch {TAG} {REPO} {WORK}")
sh(f"git -C {WORK} describe --tags --exact-match")
if not os.path.exists(f"{VENV}/bin/python"):
    sh("command -v uv >/dev/null || pip install --quiet uv")
    sh(f"uv venv --quiet --python 3.12 {VENV}")
    sh(f"uv pip install --quiet --python {VENV}/bin/python -r {WORK}/code/requirements-hosts.txt")
n = os.cpu_count() or 1
cpus = f"1-{n - 1}" if n > 2 else f"0-{n - 1}"
env = dict(os.environ, LAB_PYTHON_HOSTS=f"{VENV}/bin/python", LAB_CPUS=cpus)
env.pop("LAB_OLLAMA_URL", None)
sh(f"bash {WORK}/code/rerun_all.sh delay", env=env)
out = "/content/delay-v34.tar.gz"
sh(f"tar -C {WORK} -czf {out} results/environment results/12-refusal-signals/runs/signals-timing-idle "
   f"results/12-refusal-signals/runs/signals-timing-controls")
print("sha256", hashlib.sha256(open(out, "rb").read()).hexdigest(), out)
