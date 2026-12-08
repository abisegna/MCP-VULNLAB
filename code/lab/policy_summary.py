"""Compact summary of the records of the third-party policy check or set: one line per call."""
import glob
import json
import sys

root = sys.argv[1] if len(sys.argv) > 1 else "/content/MCP-VULNLAB/results/14-third-party-policy/check"
for f in sorted(glob.glob(f"{root}/raw/*.json")):
    try:
        r = json.load(open(f))
    except Exception as e:  # noqa: BLE001
        print("!!", f, repr(e))
        continue
    info = (r.get("info") or {}).get("server") or {}
    print(f"## {r.get('server')} | {info.get('name')} {info.get('version')} | {str(r.get('error', ''))[:160]}")
    for c in r.get("calls", []):
        o = c.get("outcome", {})
        text = str(o.get("text", ""))[:170].replace("\n", " ")
        print(f"  {c['id']:20s} {o.get('type')} err={o.get('is_error')} code={o.get('code')} "
              f"stderr={len(c.get('stderr', []))} notif={len(c.get('notifications', []))} "
              f"meta={str(c.get('relay_response_meta'))[:40]} | {text}")
