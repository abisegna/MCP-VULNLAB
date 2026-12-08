import asyncio
import csv
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError

from hosts import _pair, now, versions

HERE = Path(__file__).resolve().parent
FIELDS = ["server", "call", "kind", "client_outcome", "relay_request", "relay_response", "relay_is_error",
          "server_stderr_lines", "server_notifications", "latency_ms"]


async def probe(name, spec, timeout):
    data = Path(tempfile.mkdtemp(prefix="lab11-"))
    wire, err = data / "wire.jsonl", data / "stderr.log"
    cmd = [c.replace("{python}", sys.executable).replace("{lab}", str(HERE)) for c in spec["cmd"]]
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""), "LAB_WIRE_LOG": str(wire),
           "LAB_WIRE_OPTS": json.dumps({"cmd": cmd, "stderr_log": str(err)})}
    env.update(spec.get("env", {}))
    notes, calls, tools, info, load = [], [], [], {}, os.getloadavg()[0]

    async def on_log(params):
        notes.append({"t": now(), "level": params.level, "data": params.data})

    params = StdioServerParameters(command=sys.executable, args=[str(HERE / "wire_proxy.py")], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w, logging_callback=on_log) as session:
            init = await asyncio.wait_for(session.initialize(), 60)
            info = {"server": init.serverInfo.model_dump(), "protocol": init.protocolVersion,
                    "capabilities": init.capabilities.model_dump(exclude_none=True), "meta": init.meta,
                    "instructions": init.instructions}
            tools = [t.name for t in (await session.list_tools()).tools]
            if init.capabilities.logging:
                try:
                    await session.set_logging_level("debug")
                except Exception:
                    pass
            for call in spec["calls"]:
                seen, lines, t0 = len(notes), err.read_text(errors="replace").count("\n") if err.exists() else 0, now()
                try:
                    res = await asyncio.wait_for(session.call_tool(call["tool"], call["arguments"]), timeout)
                    text = "".join(c.text for c in res.content if getattr(c, "type", "") == "text")
                    outcome = {"type": "result", "is_error": bool(res.isError), "text": text[:400],
                               "meta": res.meta, "structured": res.structuredContent is not None}
                    if spec.get("full"):
                        outcome.update(full_text=text[:8000], structured_content=res.structuredContent,
                                       content_types=[getattr(c, "type", "") for c in res.content])
                except McpError as e:
                    outcome = {"type": "jsonrpc_error", "code": e.error.code, "text": e.error.message[:400]}
                    if spec.get("full"):
                        outcome.update(full_text=e.error.message[:8000], data=e.error.data)
                except Exception as e:
                    outcome = {"type": type(e).__name__, "text": str(e)[:400]}
                await asyncio.sleep(0.2)
                calls.append(dict(call, outcome=outcome, latency_ms=round(now() - t0 - 0, 3), t_start=t0, t_end=now(),
                                  notifications=notes[seen:],
                                  stderr=err.read_text(errors="replace").splitlines()[lines:] if err.exists() else []))
    lines = [json.loads(l) for l in wire.read_text().splitlines()] if wire.exists() else []
    replies = {l["response_to"]: l["raw"] for l in lines if "response_to" in l}
    for call, entry in zip(calls, _pair(lines)):
        call["relay"] = entry
        raw = replies.get(entry.get("id"), {})
        call["relay_response_keys"] = sorted(raw.get("result") or raw.get("error") or {})
        call["relay_response_meta"] = (raw.get("result") or {}).get("_meta")
        call["latency_ms"] = round(entry["t_response"] - entry["t"], 3) if "t_response" in entry else None
    return {"server": name, "cmd": spec["cmd"], "info": info, "tools": tools, "calls": calls, "wire_raw": lines,
            "stderr": err.read_text(errors="replace") if err.exists() else "", "versions": versions(),
            "load_average": load,
            "implementation": {f: hashlib.sha256((HERE / f).read_bytes()).hexdigest()
                               for f in ("third_party.py", "wire_proxy.py", "hosts.py")}}


def main(path):
    cfg = json.loads(Path(path).read_text())
    out = Path(path).resolve().parents[1] / "runs" / cfg["name"]
    (out / "raw").mkdir(parents=True, exist_ok=True)
    rows = []
    for name, spec in cfg["servers"].items():
        try:
            rec = asyncio.run(probe(name, spec, cfg.get("timeout", 20)))
        except BaseException as e:
            rec = {"server": name, "cmd": spec["cmd"], "error": f"{type(e).__name__}: {e}"[:500], "calls": []}
        (out / "raw" / f"{name}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1, default=str))
        for c in rec["calls"]:
            o, relay = c["outcome"], c.get("relay", {})
            rows.append({"server": name, "call": c["id"], "kind": c["kind"],
                         "client_outcome": o["type"] + (":isError" if o.get("is_error") else ""),
                         "relay_request": int(bool(relay)), "relay_response": relay.get("kind", ""),
                         "relay_is_error": relay.get("is_error", ""), "server_stderr_lines": len(c["stderr"]),
                         "server_notifications": len(c["notifications"]), "latency_ms": c["latency_ms"]})
        print(name, rec.get("error", ""), len(rec["calls"]), "calls", flush=True)
    with (out / "runs.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main(sys.argv[1])
