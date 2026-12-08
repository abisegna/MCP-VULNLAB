"""Part A of results/14-third-party-policy: each server behind the STDIO relay, five sessions each.

Run with the hosts venv: python policy_part_a.py <lab dir> <config.json> <out dir> <otlp jsonl> <replicas>
"""
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import third_party as t  # noqa: E402
from hosts import now  # noqa: E402

cfg = json.loads(Path(sys.argv[2]).read_text())
out, sink, replicas = Path(sys.argv[3]), Path(sys.argv[4]), int(sys.argv[5])
(out / "raw").mkdir(parents=True, exist_ok=True)


def sink_lines():
    return sink.read_text().splitlines() if sink.exists() else []


for name, spec in cfg["servers"].items():
    for r in range(replicas):
        path = out / "raw" / f"{name}-r{r}.json"
        if path.exists():
            continue
        before, t0 = len(sink_lines()), now()
        try:
            rec = asyncio.run(t.probe(name, dict(spec, full=True), cfg["timeout"]))
        except BaseException as e:
            rec = {"server": name, "error": f"{type(e).__name__}: {e}"[:800], "calls": []}
        rec.update(replica=r, policy=spec.get("policy"), version=spec.get("version"), t_session=[t0, now()])
        rec["otlp"] = [json.loads(line) for line in sink_lines()[before:]]
        path.write_text(json.dumps(rec, indent=1, default=str, ensure_ascii=False))
        print(name, r, rec.get("error", ""), [(c["id"], c["outcome"]["type"], c["outcome"].get("is_error"),
                                                c["outcome"].get("code"), c["outcome"].get("text", "")[:70])
                                               for c in rec["calls"]], "otlp", len(rec["otlp"]), flush=True)
