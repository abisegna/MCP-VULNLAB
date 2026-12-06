import importlib.util
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("chk", HERE / "02_check_packages.py")
chk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chk)

TABLES = HERE.parents[1] / "results" / "10-fix-in-distributed-package" / "tables"


def verdict(disc, text):
    cov = len({t for t in disc if t[1] in text}) / len(disc)
    return ("fix_present" if cov >= 0.8 else "fix_absent" if cov <= 0.2 else "inconclusive"), round(cov, 3)


def main():
    rows = [r for r in json.loads((TABLES / "package_check.json").read_text()) if r["verdict"] == "fix_present"]
    out = []
    for n, r in enumerate(rows, 1):
        eco, pkg, fx, control = r["ecosystem"], r["package"], r["fixed"], r["control"]
        res = {"ecosystem": eco, "package": pkg, "fixed": fx, "control": control}
        try:
            meta = chk.npm_meta(pkg) if eco == "npm" else chk.pypi_meta(pkg)
            arch = chk.npm_archive if eco == "npm" else chk.pypi_archive
            versions = sorted([v for v in (meta.get("versions", {}) if eco == "npm" else meta.get("releases", {}))
                               if not chk.is_prerelease(v)], key=chk.vkey)
            older = [v for v in versions if chk.vkey(v) < chk.vkey(control)]
            later = [v for v in versions if chk.vkey(v) > chk.vkey(fx)]
            per_file, gone = {}, set()
            for c in r["fix_commits"]:
                repo, sha = c.split("@")
                diff = chk.get(f"https://github.com/{repo}/commit/{sha}.diff")
                if diff:
                    add, rem = chk.file_signatures(diff)
                    for f, s in add.items():
                        per_file[f] = per_file.get(f, set()) | s
                    for s in rem.values():
                        gone |= s
            if len(r["fix_commits"]) > 1:
                per_file = {f: s - gone for f, s in per_file.items()}
            sig = set().union(*(per_file[f] for f in r["fix_files_in_package"] if f in per_file))
            cblob, ckind, _ = arch(meta, control)
            ctext = chk.archive_texts(cblob, ckind)
            disc = {t for t in sig if t[1] not in ctext}
            res["signature"] = len(disc)
            for label, pool, pick in (("negative", older, -1), ("positive", later, 0)):
                if not pool or len(disc) < 3:
                    continue
                v = pool[pick]
                blob, kind, _ = arch(meta, v)
                if blob:
                    res[label] = dict(zip(("verdict", "coverage"), verdict(disc, chk.archive_texts(blob, kind))), version=v)
        except Exception as e:
            res["error"] = str(e)[:200]
        out.append(res)
        print(f"[{n}/{len(rows)}] {pkg} {fx}: neg {res.get('negative')} pos {res.get('positive')} {res.get('error', '')}", flush=True)
    summary = {label: dict(Counter(r[label]["verdict"] for r in out if label in r)) for label in ("negative", "positive")}
    summary["packages"] = len(out)
    (TABLES / "signature_validation.json").write_text(json.dumps({"summary": summary, "rows": out}, indent=1) + "\n")
    print(summary)


if __name__ == "__main__":
    main()
