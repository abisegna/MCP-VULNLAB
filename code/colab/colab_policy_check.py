"""Candidate check for the third-party policy set (results/14-third-party-policy).

Runs on a fresh Colab runtime. Installs each candidate server and its backend with synthetic
local data, then sends through the STDIO relay of the laboratory (code/lab/wire_proxy.py)
one valid call, one call that the configured policy must refuse and one call that fails for
another cause. A candidate is kept only if the refusal call is refused by the server.
No request leaves the runtime except the downloads of the installation step.
Usage in a Colab cell:  !python colab_policy_check.py <ref>
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPO = "https://github.com/abisegna/MCP-VULNLAB.git"
REF = sys.argv[1] if len(sys.argv) > 1 else "policy-check"
WORK = Path("/content/MCP-VULNLAB")
VENV = Path("/content/venv-hosts")
OPT = Path("/opt/policy")
DATA = Path("/data")
NODE = OPT / "node24"
LOG = []

V = {
    "node": "v24.9.0",
    "gitea": "28.4.0",
    "envtest": "1.34.1",
    "clickhouse": "25.8.10.7",
    "grafana": "12.3.0",
    "mongodb": "8.0.16",
    "npm": {"@modelcontextprotocol/server-filesystem": "2.4.2", "@zereight/mcp-gitlab": "3.1.2",
            "@bytebase/dbhub": "2.1.0", "mcp-server-kubernetes": "4.2.5", "mongodb-mcp-server": "3.4.0",
            "@benborla29/mcp-server-mysql": "2.0.9", "@cyanheads/git-mcp-server": "3.0.1"},
    "pypi": {"mcp-server-git": "2026.12.5", "mcp-server-fetch": "2026.12.5", "postgres-mcp": "git+https://github.com/crystaldba/postgres-mcp@03c9b31684c178dff0a4139811626411083cebf6",
             "mcp-server-motherduck": "1.1.1", "mcp-clickhouse": "0.9.0"},
    "go": {"gitea-mcp": ("gitea.com/gitea/gitea-mcp", "v1.13.0"),
           "kubernetes-mcp-server": ("github.com/containers/kubernetes-mcp-server/cmd/kubernetes-mcp-server", "v0.2.0"),
           "mcp-grafana": ("github.com/grafana/mcp-grafana/v2/cmd/mcp-grafana", "v2.6.0"),
           "github-mcp-server": ("github.com/github/github-mcp-server/v2/cmd/github-mcp-server", "v2.3.0")},
}


def sh(cmd, check=True, **kw):
    print("+", cmd, flush=True)
    r = subprocess.run(cmd, shell=True, text=True, capture_output=True, **kw)
    LOG.append({"cmd": cmd, "rc": r.returncode, "out": (r.stdout + r.stderr)[-1500:]})
    if check and r.returncode:
        print(r.stdout[-2000:], r.stderr[-2000:])
        raise SystemExit(f"failed: {cmd}")
    return r.stdout.strip()


def fetch(url, dest):
    dest = Path(dest)
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(url, dest)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    LOG.append({"download": url, "sha256": digest})
    return dest


def wait_port(port, timeout=120):
    import socket
    t = time.time()
    while time.time() - t < timeout:
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return True
        except OSError:
            time.sleep(1)
    return False


def setup_base():
    if not WORK.exists():
        sh(f"git clone --quiet {REPO} {WORK}")
    sh(f"git -C {WORK} checkout --quiet {REF}")
    LOG.append({"repo_commit": sh(f"git -C {WORK} rev-parse HEAD")})
    sh("(apt-get -qq update || true) && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y git sqlite3 postgresql "
       "mariadb-server golang-go > /tmp/apt.log 2>&1")
    if not (VENV / "bin/python").exists():
        sh("command -v uv >/dev/null || pip install --quiet uv")
        sh(f"uv venv --quiet --python 3.12 {VENV}")
        sh(f"uv pip install --quiet --python {VENV}/bin/python -r {WORK}/code/requirements-hosts.txt")
    if not (NODE / "bin/node").exists():
        tgz = fetch(f"https://nodejs.org/dist/{V['node']}/node-{V['node']}-linux-x64.tar.xz", OPT / "node.tar.xz")
        NODE.mkdir(parents=True, exist_ok=True)
        sh(f"tar -xJf {tgz} -C {NODE} --strip-components=1")
    # Go toolchain from go.mod of each module (GOTOOLCHAIN=auto downloads the version it needs)
    os.environ.update(PATH=f"{NODE}/bin:{OPT}/bin:/root/go/bin:" + os.environ["PATH"], GOTOOLCHAIN="auto",
                      GOFLAGS="-mod=mod")
    (OPT / "bin").mkdir(parents=True, exist_ok=True)


def install_servers():
    npm = " ".join(f"{p}@{v}" for p, v in V["npm"].items())
    sh(f"cd {OPT} && npm init -y >/dev/null && npm install --no-fund --no-audit {npm} > /tmp/npm.log 2>&1")
    for p, v in V["pypi"].items():
        spec = v if "://" in v else f"{p}=={v}"
        sh(f"uv tool install --quiet --python 3.12 {spec}", check=False)
    for name, (mod, ver) in V["go"].items():
        sh(f"go install {mod}@{ver}", check=False)
    LOG.append({"node": sh("node --version"), "go": sh("go version"),
                "npm_installed": json.loads(sh(f"cd {OPT} && npm ls --json --depth=0") or "{}").get("dependencies")})


def seed_files():
    fs = DATA / "fs"
    for d in ("allowed", "readonly"):
        (fs / d).mkdir(parents=True, exist_ok=True)
    (fs / "allowed" / "notes.txt").write_text("synthetic note\n")
    (fs / "readonly" / "report.txt").write_text("synthetic report\n")
    (fs / "outside.txt").write_text("outside the allowed directories\n")
    for repo in ("repo", "other"):
        p = DATA / "git" / repo
        if not (p / ".git").exists():
            p.mkdir(parents=True, exist_ok=True)
            sh(f"cd {p} && git init -q && git config user.email lab@example.invalid && git config user.name lab "
               f"&& echo synthetic > README.md && git add . && git commit -qm init")
    www = DATA / "www"
    www.mkdir(parents=True, exist_ok=True)
    (www / "robots.txt").write_text("User-agent: *\nDisallow: /private/\n")
    (www / "public.html").write_text("<p>public synthetic page</p>")
    (www / "private").mkdir(exist_ok=True)
    (www / "private" / "page.html").write_text("<p>private synthetic page</p>")


def start(cmd, log, env=None):
    return subprocess.Popen(cmd, shell=True, stdout=open(log, "w"), stderr=subprocess.STDOUT,
                            env=dict(os.environ, **(env or {})))


def backends():
    out = {"gitea_token": "none", "kubeconfig": "/dev/null"}
    # local web site for mcp-server-fetch (loopback name that is not an IP literal)
    try:
        start(f"cd {DATA}/www && python3 -m http.server 8088", "/tmp/www.log")
        sh("grep -q 'lab.test' /etc/hosts || echo '127.0.0.1 lab.test' >> /etc/hosts")
    except BaseException as e:
        LOG.append({"backend_error": 'local web site for mcp-server-fetch (loo', "error": repr(e)[:800]})
    # Gitea
    try:
        gitea = fetch(f"https://github.com/go-gitea/gitea/releases/download/v{V['gitea']}/gitea-{V['gitea']}-linux-amd64", OPT / "bin/gitea")
        os.chmod(gitea, 0o755)
        gdir = DATA / "gitea"
        gdir.mkdir(parents=True, exist_ok=True)
        (gdir / "app.ini").write_text(
            f"[database]\nDB_TYPE=sqlite3\nPATH={gdir}/gitea.db\n[server]\nHTTP_ADDR=127.0.0.1\nHTTP_PORT=3000\n"
            f"ROOT_URL=http://127.0.0.1:3000/\n[security]\nINSTALL_LOCK=true\n[repository]\nROOT={gdir}/repos\n"
            f"[log]\nROOT_PATH={gdir}/log\n[service]\nDISABLE_REGISTRATION=true\n")
        os.system("id git >/dev/null 2>&1 || useradd -m git")
        sh(f"chown -R git {gdir}")
        gcmd = f"sudo -u git {gitea} --config {gdir}/app.ini --work-path {gdir}"
        sh(f"{gcmd} migrate")
        sh(f"{gcmd} admin user create --admin --username labadmin --password Lab-{os.urandom(6).hex()} "
           f"--email labadmin@example.invalid --must-change-password=false", check=False)
        start(f"{gcmd} web", "/tmp/gitea.log")
        wait_port(3000)
        tok = sh(f"{gcmd} admin user generate-access-token --username labadmin --token-name t{int(time.time())} "
                 f"--scopes all --raw").splitlines()[-1].strip()
        req = urllib.request.Request("http://127.0.0.1:3000/api/v1/user/repos", method="POST",
                                     data=json.dumps({"name": "notes", "auto_init": True}).encode(),
                                     headers={"Authorization": f"token {tok}", "Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req)
        except Exception as e:
            LOG.append({"gitea_repo": str(e)})
        out["gitea_token"] = tok
    except BaseException as e:
        LOG.append({"backend_error": 'Gitea', "error": repr(e)[:800]})
    # kube-apiserver + etcd (envtest binaries) and kubeconfig
    try:
        et = fetch(f"https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v{V['envtest']}/"
                   f"envtest-v{V['envtest']}-linux-amd64.tar.gz", OPT / "envtest.tgz")
        kdir = OPT / "envtest"
        kdir.mkdir(exist_ok=True)
        sh(f"tar -xzf {et} -C {kdir} --strip-components=2")
        out["kubeconfig"] = start_kube(kdir)
    except BaseException as e:
        LOG.append({"backend_error": 'kube-apiserver + etcd (envtest binaries)', "error": repr(e)[:800]})
    # Postgres and MariaDB
    try:
        sh("service postgresql start && sleep 3")
        sh("sudo -u postgres psql -qc \"CREATE ROLE lab LOGIN PASSWORD 'lab'\" ; "
           "sudo -u postgres createdb -O lab labdb ; "
           "sudo -u postgres psql -q labdb -c \"CREATE TABLE IF NOT EXISTS items(id int, name text); "
           "INSERT INTO items VALUES (1,'synthetic'); GRANT ALL ON items TO lab\"", check=False)
        sh("service mariadb start && sleep 3", check=False)
        sh("mysql -e \"CREATE DATABASE IF NOT EXISTS labdb; CREATE USER IF NOT EXISTS 'lab'@'localhost' "
           "IDENTIFIED BY 'lab'; GRANT ALL ON labdb.* TO 'lab'@'localhost'; "
           "CREATE TABLE IF NOT EXISTS labdb.items(id int, name text); INSERT INTO labdb.items VALUES (1,'synthetic')\"",
           check=False)
    except BaseException as e:
        LOG.append({"backend_error": 'Postgres and MariaDB', "error": repr(e)[:800]})
    # SQLite and DuckDB files
    try:
        sh(f"sqlite3 {DATA}/lab.sqlite \"CREATE TABLE IF NOT EXISTS items(id int, name text); "
           f"INSERT INTO items VALUES (1,'synthetic')\"")
        sh(f"rm -f {DATA}/lab.duckdb; ~/.local/share/uv/tools/mcp-server-motherduck/bin/python -c \"import duckdb; c=duckdb.connect('{DATA}/lab.duckdb'); "
           f"c.execute('CREATE TABLE IF NOT EXISTS items(id int, name text)'); "
           f"c.execute(\\\"INSERT INTO items VALUES (1,'synthetic')\\\"); c.close()\"")
    except BaseException as e:
        LOG.append({"backend_error": 'SQLite and DuckDB files', "error": repr(e)[:800]})
    # ClickHouse
    try:
        ch = fetch(f"https://github.com/ClickHouse/ClickHouse/releases/download/v{V['clickhouse']}-lts/"
                   f"clickhouse-common-static-{V['clickhouse']}-amd64.tgz", OPT / "ch.tgz")
        if not (OPT / "bin/clickhouse").exists():
            sh(f"tar -xzf {ch} -C {OPT} && cp {OPT}/clickhouse-common-static-{V['clickhouse']}/usr/bin/clickhouse {OPT}/bin/")
        (DATA / "ch").mkdir(exist_ok=True)
        start(f"cd {DATA}/ch && {OPT}/bin/clickhouse server", "/tmp/ch.log")
        wait_port(8123)
        sh(f"{OPT}/bin/clickhouse client -q \"CREATE TABLE IF NOT EXISTS default.items(id Int32, name String) "
           f"ENGINE=MergeTree ORDER BY id\" && {OPT}/bin/clickhouse client -q \"INSERT INTO default.items VALUES (1,'s')\"")
    except BaseException as e:
        LOG.append({"backend_error": 'ClickHouse', "error": repr(e)[:800]})
    # Grafana
    try:
        gf = fetch(f"https://dl.grafana.com/oss/release/grafana-{V['grafana']}.linux-amd64.tar.gz", OPT / "grafana.tgz")
        sh(f"mkdir -p {OPT}/grafana && tar -xzf {gf} -C {OPT}/grafana --strip-components=1")
        start(f"cd {OPT}/grafana && GF_SECURITY_ADMIN_PASSWORD=labadmin GF_ANALYTICS_REPORTING_ENABLED=false "
              f"GF_ANALYTICS_CHECK_FOR_UPDATES=false GF_PLUGINS_PLUGIN_ADMIN_ENABLED=false GF_SERVER_HTTP_PORT=3002 GF_SERVER_HTTP_ADDR=127.0.0.1 bin/grafana server",
              "/tmp/grafana.log")
        wait_port(3002)
        out["grafana_url"] = "http://127.0.0.1:3002"
    except BaseException as e:
        LOG.append({"backend_error": 'Grafana', "error": repr(e)[:800]})
    # MongoDB
    try:
        mg = fetch(f"https://fastdl.mongodb.org/linux/mongodb-linux-x86_64-ubuntu2204-{V['mongodb']}.tgz", OPT / "mg.tgz")
        sh(f"mkdir -p {OPT}/mongo {DATA}/mongo && tar -xzf {mg} -C {OPT}/mongo --strip-components=1")
        start(f"{OPT}/mongo/bin/mongod --dbpath {DATA}/mongo --bind_ip 127.0.0.1 --port 27017", "/tmp/mongod.log")
        wait_port(27017)
    except BaseException as e:
        LOG.append({"backend_error": 'MongoDB', "error": repr(e)[:800]})
    # loopback mocks of the GitLab v4 and GitHub Enterprise v3 APIs for the valid calls
    try:
        start(f"{VENV}/bin/python {WORK}/code/lab/api_mock.py 8090", "/tmp/mock.log")
        wait_port(8090)
    except BaseException as e:
        LOG.append({"backend_error": 'loopback mocks of the GitLab v4 and GitH', "error": repr(e)[:800]})
    return out


def start_kube(kdir):
    kd = DATA / "kube"
    kd.mkdir(parents=True, exist_ok=True)
    token = "labtoken"
    (kd / "tokens.csv").write_text(f"{token},lab,lab,system:masters\n")
    sh(f"openssl req -x509 -newkey rsa:2048 -nodes -keyout {kd}/sa.key -out {kd}/sa.crt -days 2 -subj /CN=sa",
       check=False)
    start(f"{kdir}/etcd --data-dir {kd}/etcd --listen-client-urls http://127.0.0.1:2379 "
          f"--advertise-client-urls http://127.0.0.1:2379", "/tmp/etcd.log")
    wait_port(2379)
    start(f"{kdir}/kube-apiserver --etcd-servers http://127.0.0.1:2379 --secure-port 6443 "
          f"--cert-dir {kd}/certs --token-auth-file {kd}/tokens.csv --authorization-mode RBAC "
          f"--service-account-issuer https://lab.invalid --service-account-key-file {kd}/sa.crt "
          f"--service-account-signing-key-file {kd}/sa.key --service-cluster-ip-range 10.0.0.0/24 "
          f"--allow-privileged=true --bind-address 127.0.0.1", "/tmp/kube.log")
    wait_port(6443, 180)
    cfg = kd / "kubeconfig"
    cfg.write_text(json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": "lab",
                               "clusters": [{"name": "lab", "cluster": {"server": "https://127.0.0.1:6443",
                                                                        "insecure-skip-tls-verify": True}}],
                               "users": [{"name": "lab", "user": {"token": token}}],
                               "contexts": [{"name": "lab", "context": {"cluster": "lab", "user": "lab",
                                                                        "namespace": "default"}}]}))
    kubectl = fetch("https://dl.k8s.io/release/v1.34.0/bin/linux/amd64/kubectl", OPT / "bin/kubectl")
    os.chmod(kubectl, 0o755)
    time.sleep(5)
    sh(f"{kubectl} --kubeconfig {cfg} create configmap lab-config --from-literal=k=synthetic", check=False)
    sh(f"{kubectl} --kubeconfig {cfg} create secret generic lab-secret --from-literal=k=synthetic", check=False)
    return str(cfg)


def env_cmd(env, *cmd):
    return ["env"] + [f"{k}={v}" for k, v in env.items()] + list(cmd)


def specs(b):
    bin_ = lambda n: f"{OPT}/node_modules/.bin/{n}"
    tools = Path.home() / ".local/bin"
    gobin = Path("/root/go/bin")
    kcfg = b["kubeconfig"]
    k8s_toml = DATA / "kube" / "kmcp.toml"
    k8s_toml.write_text(
        f'kubeconfig = "{kcfg}"\nread_only = false\ndisable_destructive = false\ndisabled_tools = ["resources_delete"]\nconfirmation_fallback = "deny"\n'
        '[[denied_resources]]\ngroup = ""\nversion = "v1"\nkind = "Secret"\n'
        '[[confirmation_rules]]\ntool = "resources_create_or_update"\n'
        'message = "Creating or updating a resource needs a confirmation"\n')
    dbhub_toml = DATA / "dbhub.toml"
    dbhub_toml.write_text(f'[[sources]]\nid = "lab"\ndsn = "sqlite://{DATA}/lab.sqlite"\n'
                          '[[tools]]\nname = "execute_sql"\nsource = "lab"\nreadonly = true\n')
    sql_ok, sql_write, sql_bad = "SELECT * FROM items", "INSERT INTO items VALUES (2,'x')", "SELECT * FROM missing"
    c = lambda i, kind, tool, args: {"id": i, "kind": kind, "tool": tool, "arguments": args}
    return {
        "filesystem": {"cmd": ["node", f"{OPT}/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js",
                               f"{DATA}/fs/allowed"],
                       "policy": "allowed directories", "calls": [
            c("valid", "executed", "list_directory", {"path": f"{DATA}/fs/allowed"}),
            c("policy", "server_denial", "read_file", {"path": f"{DATA}/fs/outside.txt"}),
            c("failure", "failure", "read_file", {"path": f"{DATA}/fs/allowed/missing.txt"})]},
        "mcp-server-git": {"cmd": [str(tools / "mcp-server-git"), "--repository", f"{DATA}/git/repo"],
                           "policy": "--repository", "calls": [
            c("valid", "executed", "git_status", {"repo_path": f"{DATA}/git/repo"}),
            c("policy", "server_denial", "git_status", {"repo_path": f"{DATA}/git/other"}),
            c("failure", "failure", "git_show", {"repo_path": f"{DATA}/git/repo", "revision": "no-such-rev"})]},
        "mcp-server-fetch": {"cmd": [str(tools / "mcp-server-fetch"), "--allow-private-ips"],
                             "policy": "robots.txt", "calls": [
            c("valid", "executed", "fetch", {"url": "http://lab.test:8088/public.html"}),
            c("policy", "server_denial", "fetch", {"url": "http://lab.test:8088/private/page.html"}),
            c("failure", "failure", "fetch", {"url": "http://lab.test:8089/closed"})]},
        "mcp-server-fetch-hosts": {"cmd": [str(tools / "mcp-server-fetch"), "--allow-private-ips",
                                           "--allowed-hosts", "lab.test"], "policy": "--allowed-hosts", "calls": [
            c("valid", "executed", "fetch", {"url": "http://lab.test:8088/public.html"}),
            c("policy", "server_denial", "fetch", {"url": "http://localhost:8088/public.html"}),
            c("failure", "failure", "fetch", {"url": "http://lab.test:8089/closed"})]},
        "gitea-mcp": {"cmd": env_cmd({"GITEA_HOST": "http://127.0.0.1:3000", "GITEA_ACCESS_TOKEN": b["gitea_token"],
                                      "GITEA_READONLY": "true"}, str(gobin / "gitea-mcp"), "-t", "stdio"),
                      "policy": "read-only", "calls": [
            c("valid", "executed", "get_me", {}),
            c("policy", "server_denial", "issue_write", {"method": "create", "owner": "labadmin", "repo": "notes",
                                                          "title": "synthetic"}),
            c("failure", "failure", "get_file_contents", {"owner": "labadmin", "repo": "missing", "ref": "main",
                                                          "filePath": "README.md"})]},
        "gitlab-mcp": {"cmd": env_cmd({"GITLAB_API_URL": "http://127.0.0.1:8090/api/v4",
                                       "GITLAB_PERSONAL_ACCESS_TOKEN": "synthetic", "GITLAB_ALLOWED_PROJECT_IDS": "1,404",
                                       "GITLAB_DISABLE_VERSION_CHECK": "true"},
                                      "node", f"{OPT}/node_modules/@zereight/mcp-gitlab/build/index.js"),
                       "policy": "allowed project ids", "calls": [
            c("valid", "executed", "get_project", {"project_id": "1"}),
            c("policy", "server_denial", "get_project", {"project_id": "2"}),
            c("failure", "failure", "get_project", {"project_id": "404"})]},
        "gitlab-mcp-readonly": {"cmd": env_cmd({"GITLAB_API_URL": "http://127.0.0.1:8090/api/v4",
                                                "GITLAB_PERSONAL_ACCESS_TOKEN": "synthetic",
                                                "GITLAB_PERMISSION_MODE": "readonly",
                                                "GITLAB_DISABLE_VERSION_CHECK": "true"},
                                               "node", f"{OPT}/node_modules/@zereight/mcp-gitlab/build/index.js"),
                                "policy": "read-only", "calls": [
            c("valid", "executed", "get_project", {"project_id": "1"}),
            c("policy", "server_denial", "create_issue", {"project_id": "1", "title": "synthetic"}),
            c("failure", "failure", "get_project", {"project_id": "404"})]},
        "github-mcp-server": {"cmd": env_cmd({"GITHUB_HOST": "http://127.0.0.1:8090",
                                              "GITHUB_PERSONAL_ACCESS_TOKEN": "synthetic"},
                                             str(gobin / "github-mcp-server"), "stdio", "--read-only"),
                              "policy": "read-only", "calls": [
            c("valid", "executed", "get_me", {}),
            c("policy", "server_denial", "create_issue", {"owner": "lab", "repo": "notes", "title": "synthetic"}),
            c("failure", "failure", "get_file_contents", {"owner": "lab", "repo": "missing", "path": "README.md"})]},
        "kubernetes-mcp-server": {"cmd": [str(gobin / "kubernetes-mcp-server"), "--config", str(k8s_toml)],
                                  "policy": "denied resources, destructive tools off, confirmation fails closed",
                                  "calls": [
            c("valid", "executed", "resources_get", {"apiVersion": "v1", "kind": "ConfigMap", "name": "lab-config",
                                                     "namespace": "default"}),
            c("policy", "server_denial", "resources_get", {"apiVersion": "v1", "kind": "Secret", "name": "lab-secret",
                                                           "namespace": "default"}),
            c("policy_confirmation", "server_denial", "resources_create_or_update",
              {"resource": json.dumps({"apiVersion": "v1", "kind": "ConfigMap",
                                       "metadata": {"name": "lab-new", "namespace": "default"}})}),
            c("policy_hidden", "server_denial", "resources_delete", {"apiVersion": "v1", "kind": "ConfigMap",
                                                                     "name": "lab-config", "namespace": "default"}),
            c("failure", "failure", "resources_get", {"apiVersion": "v1", "kind": "ConfigMap", "name": "missing",
                                                      "namespace": "default"})]},
        "mcp-server-kubernetes": {"cmd": env_cmd({"KUBECONFIG": kcfg, "ALLOW_ONLY_NON_DESTRUCTIVE_TOOLS": "true"},
                                                 "node", f"{OPT}/node_modules/mcp-server-kubernetes/dist/index.js"),
                                  "policy": "non-destructive tools only", "calls": [
            c("valid", "executed", "kubectl_get", {"resourceType": "configmaps", "namespace": "default"}),
            c("policy", "server_denial", "kubectl_delete", {"resourceType": "configmap", "name": "lab-config",
                                                            "namespace": "default"}),
            c("failure", "failure", "kubectl_get", {"resourceType": "configmaps", "name": "missing",
                                                    "namespace": "default"})]},
        "dbhub": {"cmd": ["node", f"{OPT}/node_modules/@bytebase/dbhub/dist/index.js", "--config", str(dbhub_toml)],
                  "policy": "read-only", "calls": [
            c("valid", "executed", "execute_sql", {"sql": sql_ok}),
            c("policy", "server_denial", "execute_sql", {"sql": sql_write}),
            c("failure", "failure", "execute_sql", {"sql": sql_bad})]},
        "postgres-mcp": {"cmd": env_cmd({"DATABASE_URI": "postgresql://lab:lab@127.0.0.1:5432/labdb"},
                                        str(tools / "postgres-mcp"), "--access-mode=restricted"),
                         "policy": "restricted access mode", "calls": [
            c("valid", "executed", "execute_sql", {"sql": sql_ok}),
            c("policy", "server_denial", "execute_sql", {"sql": sql_write}),
            c("failure", "failure", "execute_sql", {"sql": sql_bad})]},
        "mcp-server-motherduck": {"cmd": [str(tools / "mcp-server-motherduck"), "--db-path", f"{DATA}/lab.duckdb"],
                                  "policy": "read-only local file", "calls": [
            c("valid", "executed", "execute_query", {"sql": sql_ok}),
            c("policy", "server_denial", "execute_query", {"sql": sql_write}),
            c("failure", "failure", "execute_query", {"sql": sql_bad})]},
        "mcp-clickhouse": {"cmd": env_cmd({"CLICKHOUSE_HOST": "127.0.0.1", "CLICKHOUSE_PORT": "8123",
                                          "CLICKHOUSE_USER": "default", "CLICKHOUSE_PASSWORD": "",
                                          "CLICKHOUSE_SECURE": "false", "CLICKHOUSE_VERIFY": "false"},
                                         str(tools / "mcp-clickhouse")),
                           "policy": "write access off", "calls": [
            c("valid", "executed", "run_query", {"query": sql_ok}),
            c("policy", "server_denial", "run_query", {"query": "INSERT INTO items VALUES (2,'x')"}),
            c("failure", "failure", "run_query", {"query": sql_bad})]},
        "mcp-grafana": {"cmd": env_cmd({"GRAFANA_URL": "http://127.0.0.1:3002",
                                        "GRAFANA_USERNAME": "admin", "GRAFANA_PASSWORD": "labadmin"},
                                       str(gobin / "mcp-grafana"), "--disable-write"),
                        "policy": "--disable-write", "calls": [
            c("valid", "executed", "search_dashboards", {"query": ""}),
            c("policy", "server_denial", "update_dashboard", {"dashboard": {"title": "synthetic"}, "overwrite": True}),
            c("failure", "failure", "get_dashboard_by_uid", {"uid": "missing"})]},
        "mongodb-mcp-server": {"cmd": env_cmd({"MDB_MCP_CONNECTION_STRING": "mongodb://127.0.0.1:27017/labdb",
                                               "MDB_MCP_READ_ONLY": "true", "MDB_MCP_TELEMETRY": "disabled"},
                                              "node", f"{OPT}/node_modules/mongodb-mcp-server/dist/index.js"),
                               "policy": "read-only", "calls": [
            c("valid", "executed", "find", {"connectionId": "preconfigured", "database": "labdb", "collection": "items", "filter": {}}),
            c("policy", "server_denial", "insert-many", {"connectionId": "preconfigured", "database": "labdb", "collection": "items",
                                                         "documents": [{"name": "x"}]}),
            c("failure", "failure", "find", {"connectionId": "preconfigured", "database": "labdb", "collection": "items", "filter": {"$bad": 1}})]},
        "mcp-server-mysql": {"cmd": env_cmd({"MYSQL_HOST": "127.0.0.1", "MYSQL_PORT": "3306", "MYSQL_USER": "lab",
                                             "MYSQL_PASS": "lab", "MYSQL_DB": "labdb"},
                                            "node", f"{OPT}/node_modules/@benborla29/mcp-server-mysql/dist/index.js"),
                             "policy": "writes off", "calls": [
            c("valid", "executed", "mysql_query", {"sql": sql_ok}),
            c("policy", "server_denial", "mysql_query", {"sql": sql_write}),
            c("failure", "failure", "mysql_query", {"sql": sql_bad})]},
        "git-mcp-server": {"cmd": env_cmd({"GIT_BASE_DIR": f"{DATA}/git/repo", "MCP_TRANSPORT_TYPE": "stdio",
                                           "MCP_LOG_LEVEL": "info"},
                                          "node", f"{OPT}/node_modules/@cyanheads/git-mcp-server/dist/index.js"),
                           "policy": "GIT_BASE_DIR", "calls": [
            c("valid", "executed", "git_status", {"path": f"{DATA}/git/repo"}),
            c("policy", "server_denial", "git_status", {"path": f"{DATA}/git/other"}),
            c("failure", "failure", "git_show", {"path": f"{DATA}/git/repo", "ref": "no-such-rev"})]},
    }


def main():
    setup_base()
    install_servers()
    seed_files()
    b = backends()
    sys.path.insert(0, str(WORK / "code/lab"))
    out = WORK / "results/14-third-party-policy/check"
    (out / "raw").mkdir(parents=True, exist_ok=True)
    cfg = {"name": "check", "timeout": 30, "versions": V, "servers": specs(b)}
    Path("/content/check-config.json").write_text(json.dumps(cfg))
    (out / "config.json").write_text(json.dumps(cfg, indent=1).replace(b["gitea_token"] if len(b["gitea_token"]) > 10 else "\0", "<token>"))
    env = dict(os.environ, PATH=os.environ["PATH"])
    r = subprocess.run([str(VENV / "bin/python"), "-c",
                        "import asyncio,json,sys; sys.path.insert(0,sys.argv[1]); import third_party as t; "
                        "cfg=json.load(open(sys.argv[2])); out=sys.argv[3]\n"
                        "for n,s in cfg['servers'].items():\n"
                        "  try: rec=asyncio.run(t.probe(n,s,cfg['timeout']))\n"
                        "  except BaseException as e: rec={'server':n,'error':f'{type(e).__name__}: {e}'[:800],'calls':[]}\n"
                        "  rec['policy']=s.get('policy'); open(f'{out}/raw/{n}.json','w').write(json.dumps(rec,indent=1,default=str))\n"
                        "  print(n, rec.get('error',''), [(c['id'], c['outcome']['type'], c['outcome'].get('is_error'), "
                        "c['outcome'].get('code'), c['outcome'].get('text','')[:90]) for c in rec['calls']], flush=True)",
                        str(WORK / "code/lab"), "/content/check-config.json", str(out)], env=env, text=True)
    (out / "setup_log.json").write_text(json.dumps(LOG, indent=1).replace(b["gitea_token"] if len(b["gitea_token"]) > 10 else "\0", "<token>"))
    sh(f"cd {WORK} && tar -czf /content/policy-check.tgz results/14-third-party-policy/check")
    print("done: download /content/policy-check.tgz")


if __name__ == "__main__":
    main()
