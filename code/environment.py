import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30, cwd=ROOT).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def cpu_model():
    if sys.platform == "darwin":
        return run(["sysctl", "-n", "machdep.cpu.brand_string"])
    for line in Path("/proc/cpuinfo").read_text().splitlines() if Path("/proc/cpuinfo").exists() else []:
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    return platform.processor()


def busiest(n=10):
    out = run(["ps", "-Ao", "pcpu=,comm="]) or ""
    rows = []
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            rows.append((float(parts[0]), Path(parts[1]).name))
    return [f"{c:.1f} {name}" for c, name in sorted(rows, reverse=True)[:n]]


def ollama_models():
    url = os.environ.get("LAB_OLLAMA_URL")
    if not url:
        return None
    headers = {"Authorization": f"Bearer {os.environ['LAB_OLLAMA_KEY']}"} if os.environ.get("LAB_OLLAMA_KEY") else {}
    try:
        with urllib.request.urlopen(urllib.request.Request(url.rstrip("/") + "/api/tags", headers=headers), timeout=30) as r:
            return {m["name"]: m["digest"] for m in json.load(r)["models"]}
    except (OSError, ValueError, KeyError):
        return None


def main(stage):
    affinity = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None
    rec = {
        "stage": stage,
        "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "commit": run(["git", "rev-parse", "HEAD"]),
        "describe": run(["git", "describe", "--tags", "--always", "--dirty"]),
        "dirty_code": run(["git", "status", "--porcelain", "--", "code"]),
        "system": platform.platform(),
        "machine": platform.machine(),
        "cpu_model": cpu_model(),
        "cpu_count": os.cpu_count(),
        "cpu_affinity": affinity,
        "load_average": os.getloadavg(),
        "python": sys.version,
        "executable": sys.executable.replace(str(Path.home()), "~"),
        "packages": sorted(f"{d.metadata['Name']}=={d.version}" for d in importlib.metadata.distributions()),
        "busiest_processes": busiest(),
        "ollama_models": ollama_models(),
    }
    out = ROOT / "results" / "environment"
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{stage}-{platform.system().lower()}-{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}.json"
    path.write_text(json.dumps(rec, indent=1) + "\n")
    print(path.relative_to(ROOT))


if __name__ == "__main__":
    main(sys.argv[1])
