import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OSV = ROOT / "data" / "osv"
OUT = ROOT / "results" / "10-fix-in-distributed-package" / "runs" / "advisories_mcp.json"

TEXT_RE = re.compile(r"model context protocol|\bmcp server", re.I)
COMMIT_RE = re.compile(r"https://github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})", re.I)
PR_RE = re.compile(r"https://github\.com/([^/]+/[^/]+)/pull/(\d+)", re.I)
REPO_RE = re.compile(r"https://github\.com/([^/#?]+/[^/#?]+)", re.I)


def fixed_versions(affected):
    out = []
    for rng in affected.get("ranges", []):
        if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        for ev in rng.get("events", []):
            if "fixed" in ev:
                out.append(ev["fixed"])
    return out


def main():
    rows = []
    for eco, fname in (("npm", "npm-all.zip"), ("PyPI", "PyPI-all.zip")):
        with zipfile.ZipFile(OSV / fname) as z:
            for name in z.namelist():
                if not name.endswith(".json"):
                    continue
                adv = json.loads(z.read(name))
                if adv.get("withdrawn"):
                    continue
                text = (adv.get("summary") or "") + " " + (adv.get("details") or "")
                text_hit = bool(TEXT_RE.search(text))
                for aff in adv.get("affected", []):
                    pkg = aff.get("package", {})
                    if pkg.get("ecosystem") != eco:
                        continue
                    pname = pkg.get("name", "")
                    if "mcp" not in pname.lower() and not text_hit:
                        continue
                    refs = [r.get("url", "") for r in adv.get("references", [])]
                    commits = sorted({(m.group(1).lower(), m.group(2).lower())
                                      for u in refs for m in [COMMIT_RE.search(u)] if m})
                    prs = sorted({(m.group(1).lower(), m.group(2))
                                  for u in refs for m in [PR_RE.search(u)] if m})
                    repos = sorted({m.group(1).lower().removesuffix(".git")
                                    for u in refs for m in [REPO_RE.search(u)] if m
                                    and m.group(1).split("/")[0].lower() not in ("advisories",)})
                    rows.append({
                        "id": adv["id"],
                        "aliases": adv.get("aliases", []),
                        "published": adv.get("published"),
                        "modified": adv.get("modified"),
                        "summary": adv.get("summary", ""),
                        "ecosystem": eco,
                        "package": pname,
                        "name_match": "mcp" in pname.lower(),
                        "text_match": text_hit,
                        "fixed": fixed_versions(aff),
                        "fix_commits": [f"{r}@{c}" for r, c in commits],
                        "fix_prs": [f"{r}#{n}" for r, n in prs],
                        "repos": repos,
                        "severity": [s.get("score") for s in adv.get("severity", [])],
                    })
    rows.sort(key=lambda r: (r["ecosystem"], r["package"], r["id"]))
    OUT.write_text(json.dumps(rows, indent=1))
    testable = [r for r in rows if r["fixed"]]
    print(f"advisory x package rows: {len(rows)}")
    print(f"  with a declared fixed version: {len(testable)}")
    print(f"  ... and a fix commit reference: {sum(1 for r in testable if r['fix_commits'])}")
    print(f"  distinct advisories: {len({r['id'] for r in rows})}")
    print(f"  distinct packages:   {len({(r['ecosystem'], r['package']) for r in rows})}")
    for eco in ("npm", "PyPI"):
        print(f"  {eco}: {sum(1 for r in rows if r['ecosystem'] == eco)}")


if __name__ == "__main__":
    sys.exit(main())
