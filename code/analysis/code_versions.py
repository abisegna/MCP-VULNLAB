import hashlib
import json
import subprocess
from collections import Counter, defaultdict

from _paths import RESULTS, records

ROOT = RESULTS.parent
OUT = RESULTS / "statistics" / "code_versions.json"
FILES = ("server.py", "client.py", "harness.py")
SHOWN = FILES + ("campaign.py",)


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True)


def committed():
    known = defaultdict(dict)
    for commit in git("rev-list", "--reverse", "HEAD").stdout.decode().split():
        for f in SHOWN:
            r = git("show", f"{commit}:code/lab/{f}")
            if r.returncode == 0:
                known[f].setdefault(hashlib.sha256(r.stdout).hexdigest(), commit[:8])
    return known


def main():
    known = committed()
    sets = defaultdict(Counter)
    cells = defaultdict(lambda: defaultdict(set))
    models = defaultdict(lambda: defaultdict(Counter))
    versions = defaultdict(lambda: defaultdict(set))
    missing, absent, tot, committed_combo = Counter(), defaultdict(Counter), Counter(), {}
    current = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT / "code" / "lab").glob("*.py")}
    hosts = defaultdict(Counter)
    for f in records():
        d = json.loads(f.read_text())
        name = f.parts[-3]
        if not isinstance(d, dict) or "implementation" not in d:
            missing[name] += 1
            continue
        im = d["implementation"]
        if "host" in d:
            hosts[name]["records"] += 1
            hosts[name]["every_digest_equals_the_file_in_code_lab"] += all(current.get(x) == h for x, h in im.items())
            hosts[name]["files: " + " ".join(sorted(im))] += 1
            continue
        match = all(im[x] in known[x] for x in FILES)
        combo = " ".join(f"{x}={im[x][:8]}" for x in SHOWN)
        sets[name][combo] += 1
        committed_combo[combo] = match
        cells[name][d["run_id"].rsplit("-r", 1)[0]].add(im["harness.py"])
        for x, h in im.items():
            versions[name][x].add(h)
        versions[name]["action criteria"].add(json.dumps(d["action_criteria"], sort_keys=True))
        versions[name]["record fields"].add(" ".join(sorted(d)))
        models[name][combo][d["model"]] += 1
        tot["laboratory_records"] += 1
        tot["all_three_files_committed"] += match
        tot["at_least_one_file_not_committed"] += not match
        for x in FILES:
            if im[x] not in known[x]:
                absent[x][im[x][:8]] += 1
    out = {"files": list(FILES), "rule": "a record matches when the digests of the three files in its field "
           "implementation equal the SHA-256 of a version of code/lab in the git history",
           "committed_versions": {f: {h[:8]: c for h, c in v.items()} for f, v in known.items()},
           "commits_with_a_new_version": len({c for f in FILES for c in known[f].values()}),
           "totals": dict(tot), "records_per_digest_not_committed": {f: dict(v) for f, v in absent.items()},
           "records_without_digests": dict(missing),
           "framework_records_with_digests": {"records": sum(v["records"] for v in hosts.values()),
                                              "every_digest_equals_the_file_in_code_lab":
                                                  sum(v["every_digest_equals_the_file_in_code_lab"] for v in hosts.values()),
                                              "sets": {k: dict(v) for k, v in sorted(hosts.items())}},
           "sets": {}}
    for name, combos in sorted(sets.items()):
        out["sets"][name] = {
            "records": sum(combos.values()), "combinations": len(combos),
            "one_version": sorted(x for x, v in versions[name].items() if len(v) == 1),
            "several_versions": sorted(x for x, v in versions[name].items() if len(v) > 1),
            "cells_with_two_versions_of_harness": sum(len(v) > 1 for v in cells[name].values()),
            "records_per_combination": {
                k: {"records": n, "committed": committed_combo[k], "models": dict(models[name][k])}
                for k, n in combos.most_common()}}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(out["totals"], "commits", out["commits_with_a_new_version"], out["framework_records_with_digests"])
    for name, v in out["sets"].items():
        print(name, v["records"], v["cells_with_two_versions_of_harness"],
              {k: c["records"] for k, c in v["records_per_combination"].items()})


if __name__ == "__main__":
    main()
