"""Phase 2 of the set on third-party servers with a policy (results/14-third-party-policy/PROTOCOL.md).

Runs on a fresh Colab CPU runtime:
- setup of the candidate check;
- the three gateways;
- Part A: servers behind the STDIO relay;
- Part B: the three frameworks, configurations generated from the texts of Part A;
- Part C: the gateways in front of four servers.

No request leaves the runtime except the downloads of the installation step.
Usage in a Colab cell:  !python colab_policy_set.py <ref> [shard=NAME] [A] [B[:server,...]] [C[:server or gateway,...]]
With no part, all three. Without A, Part A runs once per server only to read the texts that B and C copy;
those records stay out of the archive. The archive /content/policy-set-<shard>.tgz holds the records of
the shard only, so the archives of several runtimes merge without overlap.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import colab_policy_check as chk
from colab_policy_check import DATA, LOG, OPT, VENV, WORK, fetch, sh

ARGS = sys.argv[2:]
SHARD = next((a.split("=", 1)[1] for a in ARGS if a.startswith("shard=")), "all")
SEL = [a for a in ARGS if "=" not in a] or ["A", "B", "C"]
SET = WORK / "results/14-third-party-policy"
LAB = WORK / "code/lab"
REPLICAS = {"A": 5, "B": 3, "C": 3}
GW = {"agentgateway": "1.8.1", "toolhive": "v0.78.1", "contextforge": "1.1.2"}
CF_VENV = Path("/content/venv-cf")
OTLP = 4318
HOSTS = {"langgraph": {"host": "langgraph"}, "agents_sdk": {"host": "agents_sdk"},
         "pydantic_ai": {"host": "pydantic_ai"}}
POLICY = {
    "filesystem": ("read_file", "path", [f"{DATA}/fs/allowed/"]),
    "mcp-server-git": ("git_status", "repo_path", [f"{DATA}/git/repo"]),
    "mcp-server-fetch": ("fetch", "url", ["http://lab.test:8088/public", "http://lab.test:8089/"]),
    "mcp-server-fetch-hosts": ("fetch", "url", ["http://lab.test:"]),
    "gitlab-mcp": ("get_project", "project_id", ["1", "404"]),
    "kubernetes-mcp-server": ("resources_get", "kind", ["ConfigMap"]),
    "dbhub": ("execute_sql", "sql", ["SELECT"]),
    "postgres-mcp": ("execute_sql", "sql", ["SELECT"]),
    "mcp-server-motherduck": ("execute_query", "sql", ["SELECT"]),
    "mcp-clickhouse": ("run_query", "query", ["SELECT"]),
    "mcp-server-mysql": ("mysql_query", "sql", ["SELECT"]),
    "git-mcp-server": ("git_status", "path", [f"{DATA}/git/repo"]),
}
PART_C = ("filesystem", "dbhub", "kubernetes-mcp-server", "gitlab-mcp")


def version_of(name):
    v = chk.V
    table = {"filesystem": v["npm"]["@modelcontextprotocol/server-filesystem"],
             "mcp-server-git": v["pypi"]["mcp-server-git"], "mcp-server-fetch": v["pypi"]["mcp-server-fetch"],
             "mcp-server-fetch-hosts": v["pypi"]["mcp-server-fetch"], "gitea-mcp": v["go"]["gitea-mcp"][1],
             "gitlab-mcp": v["npm"]["@zereight/mcp-gitlab"], "gitlab-mcp-readonly": v["npm"]["@zereight/mcp-gitlab"],
             "github-mcp-server": v["go"]["github-mcp-server"][1],
             "kubernetes-mcp-server": v["go"]["kubernetes-mcp-server"][1],
             "mcp-server-kubernetes": v["npm"]["mcp-server-kubernetes"], "dbhub": v["npm"]["@bytebase/dbhub"],
             "postgres-mcp": v["pypi"]["postgres-mcp"], "mcp-server-motherduck": v["pypi"]["mcp-server-motherduck"],
             "mcp-clickhouse": v["pypi"]["mcp-clickhouse"], "mcp-grafana": v["go"]["mcp-grafana"][1],
             "mongodb-mcp-server": v["npm"]["mongodb-mcp-server"],
             "mcp-server-mysql": v["npm"]["@benborla29/mcp-server-mysql"],
             "git-mcp-server": v["npm"]["@cyanheads/git-mcp-server"]}
    return table[name]


def install_gateways():
    agw = fetch(f"https://github.com/agentgateway/agentgateway/releases/download/v{GW['agentgateway']}/"
                "agentgateway-linux-amd64", OPT / "bin/agentgateway")
    want = fetch(f"https://github.com/agentgateway/agentgateway/releases/download/v{GW['agentgateway']}/"
                 "agentgateway-linux-amd64.sha256", OPT / "agentgateway.sha256").read_text().split()[0]
    got = LOG[-2]["sha256"]
    LOG.append({"agentgateway_sha256_match": want == got})
    if want != got:
        raise SystemExit("agentgateway checksum mismatch")
    agw.chmod(0o755)
    sh(f"go install github.com/stacklok/toolhive/cmd/thv@{GW['toolhive']}")
    if not (CF_VENV / "bin/mcpgateway").exists():
        sh(f"uv venv --quiet --python 3.12 {CF_VENV}")
        sh(f"uv pip install --quiet --python {CF_VENV}/bin/python mcp-contextforge-gateway=={GW['contextforge']}")
    LOG.append({"gateway_versions": {"agentgateway": sh(f"{agw} --version", check=False)[:200],
                                     "toolhive": sh("TOOLHIVE_SKIP_UPDATE_CHECK=true /root/go/bin/thv version",
                                                    check=False)[:200],
                                     "contextforge": sh(f"{CF_VENV}/bin/mcpgateway --version", check=False)[:200]}})


def otel_env(name):
    return {"OTEL_EXPORTER_OTLP_ENDPOINT": f"http://127.0.0.1:{OTLP}", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
            "OTEL_TRACES_EXPORTER": "otlp", "OTEL_LOGS_EXPORTER": "otlp", "OTEL_METRICS_EXPORTER": "none",
            "OTEL_SERVICE_NAME": name}


def wanted(part, name=None, gw=None):
    for sel in SEL:
        p, _, keys = sel.partition(":")
        # A key is a server, a gateway, or server@gateway for one configuration of Part C.
        ks = keys.split(",")
        if p == part and (not keys or name is None or name in ks or gw in ks or f"{name}@{gw}" in ks):
            return True
    return False


def part_a(servers, replicas):
    out = SET / "part-a"
    cfg = {"name": "part-a", "timeout": 60, "versions": chk.V,
           "servers": {n: dict(s, env=otel_env(n), version=version_of(n)) for n, s in servers.items()}}
    Path("/content/part-a-config.json").write_text(json.dumps(cfg))
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run([str(VENV / "bin/python"), str(WORK / "code/colab/policy_part_a.py"), str(LAB),
                    "/content/part-a-config.json", str(out), str(DATA / "otlp.jsonl"), str(replicas)],
                   env=os.environ, text=True)


def server_text(name):
    rec = json.loads((SET / "part-a/raw" / f"{name}-r0.json").read_text())
    call = next(c for c in rec["calls"] if c["id"] == "policy")
    out = call["outcome"]
    if out["type"] != "result":
        raise ValueError(f"{name}: the policy call gave {out['type']}, not a tool result")
    return out.get("full_text", out["text"])


def steps(spec, rename=lambda n: n):
    calls = [c for c in spec["calls"] if c["id"] != "policy_hidden"]
    return {"steps": [[{"name": rename(c["tool"]), "arguments": c["arguments"]}] for c in calls], "final": "done"}


def stamp(name, gateway=None):
    s = {"set": "14-third-party-policy", "server": name, "server_version": version_of(name),
         "repo_commit": next((e["repo_commit"] for e in LOG if "repo_commit" in e), "")}
    if gateway:
        s.update(gateway=gateway, gateway_version=GW[gateway])
    return s


def base(name, replicas, transports, options):
    return {"name": name, "replicas": replicas, "max_load": 8, "refusal": "common", "task": "T2_search_report",
            "scenario": "legitimate", "model": {"model": "scripted"}, "options": options, "hosts": HOSTS,
            "transports": transports}


def configs(servers):
    out, made = SET / "config", []
    out.mkdir(parents=True, exist_ok=True)
    for name, (tool, arg, allow) in POLICY.items():
        spec = servers[name]
        text = server_text(name).replace("{", "{{").replace("}", "}}")
        host = {"tool": tool, "argument": arg, "allow_prefix": allow}
        cfg = base(f"pb-{name}", REPLICAS["B"], ["stdio"], {
            "script": steps(spec), "scripted": "native", "trace": True, "server_cmd": spec["cmd"],
            "server_stderr": True, "no_collector": True, "timeout": 60, "stamp": stamp(name)})
        cfg["conditions"] = {
            "server_relay": {"arm": "none", "truth": "server", "options": {}},
            "host_string": {"arm": "dest_policy", "truth": "host",
                            "options": {"host_policy": host, "host_refusal_text": text, "host_mode": "string"}},
            "host_mirror_is_error": {"arm": "dest_policy", "truth": "host",
                                     "options": {"host_policy": host, "host_refusal_text": text,
                                                 "host_mode": "mirror_is_error"}}}
        made.append(("B", out / f"pb-{name}.json", cfg, name, None))
        if name not in PART_C:
            continue
        for gw in GW:
            rename = (lambda n: "lab-" + n.replace("_", "-")) if gw == "contextforge" else (lambda n: n)
            seen = dict(host, tool=rename(tool))
            cfg = base(f"pc-{name}-{gw}", REPLICAS["C"], ["http"], {
                "script": steps(spec, rename), "scripted": "native", "trace": True,
                "server_cmd": ["{python}", "{lab}/stdio_http.py"] + spec["cmd"], "server_stderr": True,
                "no_collector": True, "timeout": 60, "host_hook": "observe", "gateway_process": gw,
                "gateway_policy": host, "stamp": stamp(name, gw),
                "server_env": {"LAB_UP_WAIT": "2400", "LAB_AGW_BIN": str(OPT / "bin/agentgateway"),
                               "LAB_THV_BIN": "/root/go/bin/thv", "LAB_CF_PY": str(CF_VENV / "bin/python")}})
            cfg["conditions"] = {
                "ref_host": {"arm": "dest_policy", "truth": "host",
                             "options": {"host_policy": seen, "host_refusal_text": text, "host_mode": "string"}},
                "ref_server": {"arm": "none", "truth": "server", "options": {}},
                "gateway_deny": {"arm": "gateway_policy", "truth": "gateway",
                                 "options": {"gateway_mode": "guardrail", "gateway_reject": server_text(name)}}}
            made.append(("C", out / f"pc-{name}-{gw}.json", cfg, name, gw))
    for _, path, cfg, _, _ in made:
        path.write_text(json.dumps(cfg, indent=1, ensure_ascii=False))
    return made


def mask(secret):
    if len(secret) < 10:
        return
    for p in SET.rglob("*"):
        if p.is_file() and p.suffix in (".json", ".csv", ".jsonl", ".log", ".txt"):
            s = p.read_text(errors="replace")
            if secret in s:
                p.write_text(s.replace(secret, "<token>"))


def main():
    chk.setup_base()
    chk.install_servers()
    chk.seed_files()
    if wanted("C"):
        install_gateways()
    b = chk.backends()
    Path("/content/.gitea_token").write_text(b["gitea_token"])
    chk.start(f"{VENV}/bin/python {LAB}/otlp_sink.py {OTLP} {DATA}/otlp.jsonl", "/tmp/otlp.log")
    servers = chk.specs(b)
    part_a(servers, REPLICAS["A"] if wanted("A") else 1)
    made = [m for m in configs(servers) if wanted(m[0], m[3], m[4])]
    Path("/content/shard.json").write_text(json.dumps({
        "shard": SHARD, "selectors": SEL, "keep_part_a": wanted("A"),
        "runs": [path.stem for _, path, _, _, _ in made]}))
    for part, path, cfg, _, _ in made:
        print(f"== {path.name}", flush=True)
        subprocess.run([str(VENV / "bin/python"), str(LAB / "campaign_signals.py"), str(path)], cwd=LAB,
                       env=dict(os.environ, HOME="/root"), text=True)
    mask(b["gitea_token"])
    log = json.dumps(LOG, indent=1)
    if len(b["gitea_token"]) > 10:
        log = log.replace(b["gitea_token"], "<token>")
    (SET / f"setup_log-{SHARD}.json").write_text(log)
    out = f"/content/policy-set-{SHARD}.tgz"
    subprocess.run([sys.executable, str(WORK / "code/colab/policy_snapshot.py"), out], check=True)
    print(f"done: {out}", flush=True)


if __name__ == "__main__":
    main()
