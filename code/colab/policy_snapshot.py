"""Archive of the records of one shard of results/14-third-party-policy, with the Gitea token masked.

Usage: python policy_snapshot.py <out.tgz>
Reads /content/shard.json (written by colab_policy_set.py) and /content/.gitea_token. Before the
shard file exists it archives the run log only. Safe to call while the runs go on.
"""
import io
import json
import os
import sys
import tarfile
from pathlib import Path

ROOT = Path("/content/MCP-VULNLAB")
SET = ROOT / "results/14-third-party-policy"
LOGS = [Path("/content/policy-set.log")]


def main(out):
    shard_file = Path("/content/shard.json")
    shard = json.loads(shard_file.read_text()) if shard_file.exists() else {"shard": "setup", "runs": []}
    token_file = Path("/content/.gitea_token")
    token = token_file.read_text().strip().encode() if token_file.exists() else b""
    files = []
    for name in shard["runs"]:
        files += [SET / "config" / f"{name}.json"] + sorted((SET / "runs" / name).rglob("*"))
    if shard.get("keep_part_a"):
        files += sorted((SET / "part-a").rglob("*"))
    files += sorted(SET.glob(f"setup_log-{shard['shard']}.json"))
    tmp = out + ".tmp"
    with tarfile.open(tmp, "w:gz") as tar:
        def add(path, arcname):
            data = path.read_bytes()
            if len(token) > 10:
                data = data.replace(token, b"<token>")
            info = tarfile.TarInfo(arcname)
            info.size, info.mtime = len(data), int(path.stat().st_mtime)
            tar.addfile(info, io.BytesIO(data))
        for f in files:
            if f.is_file():
                add(f, str(f.relative_to(ROOT)))
        for f in LOGS:
            if f.exists():
                add(f, f"results/14-third-party-policy/logs/{shard['shard']}.log")
        meta = json.dumps(shard).encode()
        info = tarfile.TarInfo(f"results/14-third-party-policy/logs/{shard['shard']}-shard.json")
        info.size = len(meta)
        tar.addfile(info, io.BytesIO(meta))
    os.replace(tmp, out)
    print(out, os.path.getsize(out), flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
