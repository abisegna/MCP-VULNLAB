import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("chk", HERE / "02_check_packages.py")
chk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chk)

REPO = "Aas-ee/open-webSearch"
COMMITS = ["8c35c6bb5b7690ca2740eef135e74ebc43571614", "2ef272cd4a37cadc8b102824b11eb0e5bf037ff5"]

sig = set()
for c in COMMITS:
    s, files = chk.signature_from_diff(chk.get(f"https://github.com/{REPO}/commit/{c}.diff"))
    sig |= s
    print(c[:8], "files:", files)
meta = chk.npm_meta("open-websearch")
texts = {}
for v in ("2.1.6", "2.1.7", "2.1.8"):
    blob, kind, info = chk.npm_archive(meta, v)
    texts[v] = chk.archive_texts(blob, kind)
    print(v, "gitHead", info["gitHead"], "chars", len(texts[v]))
disc = {t for t in sig if t[1] not in texts["2.1.6"]}
res = {}
for v in ("2.1.7", "2.1.8"):
    found = {t for t in disc if t[1] in texts[v]}
    cov = len(found) / len(disc)
    verdict = "fix_present" if cov >= 0.8 else "fix_absent" if cov <= 0.2 else "inconclusive"
    res[v] = {"signature": len(disc), "found": len(found), "coverage": round(cov, 3), "verdict": verdict,
              "found_sample": sorted(t[1] for t in found)[:10]}
print(json.dumps(res, indent=1))
(HERE.parents[1] / "results" / "10-fix-in-distributed-package" / "runs" / "validation" / "open_websearch_validation.json").write_text(json.dumps(res, indent=1))
ok = res["2.1.7"]["verdict"] == "fix_absent" and res["2.1.8"]["verdict"] == "fix_present"
print("VALIDATION", "PASSED" if ok else "FAILED")
