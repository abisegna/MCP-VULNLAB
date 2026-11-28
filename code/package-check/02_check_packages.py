import io
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "results" / "10-fix-in-distributed-package"
CACHE = ROOT / "data" / "package-cache"
OUT = DATA / "tables" / "package_check.json"
UA = {"User-Agent": "research-tag-vs-package-check/0.1"}

CODE_EXT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".py")
SKIP_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|docs?|examples?|\.github)(/|$)|"
                       r"\.(test|spec)\.[a-z]+$|(^|/)test[-_][^/]*$|"
                       r"(changelog|readme|license)", re.I)
STR_RE = re.compile(r"""(?:"([^"\\\n]{4,120})"|'([^'\\\n]{4,120})'|`([^`\\\n]{4,120})`)""")
ID_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{5,}")
STOP = set("""return import export default function const string number boolean
object undefined length prototype require module exports typeof instanceof
console process Promise Object Array String Number Boolean Error throw
self__ __init__ isinstance kwargs Optional raise lambda assert""".split())


def get(url, binary=False, tries=3):
    key = CACHE / urllib.parse.quote(url, safe="")[:240]
    if key.exists():
        b = key.read_bytes()
        return b if binary else b.decode("utf-8", "replace")
    last = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                b = r.read()
            key.parent.mkdir(parents=True, exist_ok=True)
            key.write_bytes(b)
            time.sleep(0.3)
            return b if binary else b.decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code in (404, 410, 451):
                return None
            last = e
        except Exception as e:
            last = e
        time.sleep(2 * (i + 1))
    raise RuntimeError(f"fetch failed {url}: {last}")


def tokens(text):
    out = set()
    for m in STR_RE.finditer(text):
        s = next(g for g in m.groups() if g is not None).strip()
        if len(s) >= 4 and not s.isspace():
            out.add(("s", s))
    for m in ID_RE.finditer(text):
        w = m.group(0)
        if w not in STOP:
            out.add(("i", w))
    return out


COMMENT_LINE = re.compile(r"^\s*(//|#|\*|/\*|\"\"\"|''')")
TRAILING_COMMENT = re.compile(r"\s(//|#)\s.*$")
TYPE_ONLY = re.compile(r"^\s*(export\s+)?(import\s+type\b|interface\b|type\s+\w+\s*=|declare\b)")
TS_ANNOT = re.compile(r":\s*[A-Z][A-Za-z0-9_]*(<[^>]*>)?(\[\])?")


def code_only(line, path):
    if COMMENT_LINE.match(line) or TYPE_ONLY.match(line):
        return ""
    line = TRAILING_COMMENT.sub("", line)
    if path.endswith((".ts", ".tsx", ".mts", ".cts")):
        line = TS_ANNOT.sub(":", line)
    return line


def signature_from_diff(diff):
    added, removed, files = [], [], []
    cur, keep = None, False
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            cur = line.split(" b/", 1)[-1]
            keep = cur.lower().endswith(CODE_EXT) and not SKIP_PATH.search(cur)
            if keep:
                files.append(cur)
            continue
        if not keep or line.startswith(("+++", "---")):
            continue
        if line.startswith("+"):
            added.append(code_only(line[1:], cur))
        elif line.startswith("-"):
            removed.append(code_only(line[1:], cur))
    sig = tokens("\n".join(added)) - tokens("\n".join(removed))
    return sig, files


def file_signatures(diff):
    out, removed, cur, keep, add, rem = {}, {}, None, False, [], []

    def flush():
        if cur and keep:
            out[cur] = out.get(cur, set()) | (tokens("\n".join(add)) - tokens("\n".join(rem)))
            removed[cur] = removed.get(cur, set()) | tokens("\n".join(rem))
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            flush()
            cur = line.split(" b/", 1)[-1]
            keep = cur.lower().endswith(CODE_EXT) and not SKIP_PATH.search(cur)
            add, rem = [], []
            continue
        if not keep or line.startswith(("+++", "---")):
            continue
        if line.startswith("+"):
            add.append(code_only(line[1:], cur))
        elif line.startswith("-"):
            rem.append(code_only(line[1:], cur))
    flush()
    return out, removed


GENERIC_STEMS = {"index", "server", "main", "config", "__init__", "utils", "types", "app", "cli", "core", "util", "constants"}


def stem_parent(path):
    parts = path.replace("\\", "/").split("/")
    stem = parts[-1].split(".")[0].lower()
    parent = parts[-2].lower() if len(parts) > 1 else ""
    return stem, parent


def shipped(fix_path, names):
    st, par = stem_parent(fix_path)
    for n in names:
        s2, p2 = stem_parent(n)
        if s2 == st and (st not in GENERIC_STEMS or p2 == par):
            return True
    return False


def archive_names(blob, kind):
    if kind == "tgz":
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
            return [m.name for m in t.getmembers() if m.isfile() and m.name.lower().endswith(CODE_EXT)]
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        return [n for n in z.namelist() if n.lower().endswith(CODE_EXT)]


def archive_texts(blob, kind):
    parts = []
    if kind == "tgz":
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
            for m in t.getmembers():
                if m.isfile() and m.name.lower().endswith(CODE_EXT + (".json",)) and m.size < 8_000_000:
                    parts.append(t.extractfile(m).read().decode("utf-8", "replace"))
    else:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for n in z.namelist():
                if n.lower().endswith(CODE_EXT) and z.getinfo(n).file_size < 8_000_000:
                    parts.append(z.read(n).decode("utf-8", "replace"))
    return "\n".join(parts)


def vkey(v):
    out = []
    for p in re.split(r"[.\-+]", v):
        out.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return out


def is_prerelease(v):
    return bool(re.search(r"[a-zA-Z]", v.split("+")[0]))


def npm_meta(pkg):
    txt = get("https://registry.npmjs.org/" + urllib.parse.quote(pkg, safe="@"))
    return json.loads(txt) if txt else None


def pypi_meta(pkg):
    txt = get(f"https://pypi.org/pypi/{pkg}/json")
    return json.loads(txt) if txt else None


def npm_archive(meta, ver):
    v = meta.get("versions", {}).get(ver)
    if not v:
        return None, None, {}
    blob = get(v["dist"]["tarball"], binary=True)
    info = {"gitHead": v.get("gitHead"), "tarball": v["dist"]["tarball"]}
    return blob, "tgz", info


def pypi_archive(meta, ver):
    files = meta.get("releases", {}).get(ver) or []
    wheel = [f for f in files if f["filename"].endswith("-none-any.whl")]
    sdist = [f for f in files if f["packagetype"] == "sdist" and f["filename"].endswith((".tar.gz", ".zip"))]
    if wheel:
        f = wheel[0]
        return get(f["url"], binary=True), "zip", {"file": f["filename"]}
    if sdist:
        f = sdist[0]
        kind = "tgz" if f["filename"].endswith(".tar.gz") else "zip"
        return get(f["url"], binary=True), kind, {"file": f["filename"]}
    return None, None, {"file": None}


def canonical(adv):
    ids = [adv["id"]] + adv["aliases"]
    ghsa = sorted(i for i in ids if i.startswith("GHSA-"))
    cve = sorted(i for i in ids if i.startswith("CVE-"))
    return (ghsa or cve or [adv["id"]])[0], (cve[0] if cve else "")


def main(only=None):
    advs = json.loads((DATA / "runs" / "advisories_mcp.json").read_text())
    groups = {}
    for a in advs:
        if not a["fix_commits"]:
            continue
        cid, cve = canonical(a)
        for fx in a["fixed"]:
            g = groups.setdefault((a["ecosystem"], a["package"], fx), {
                "advisories": set(), "cves": set(), "commits": set(), "summary": a["summary"],
                "name_match": a["name_match"]})
            g["advisories"].add(cid)
            if cve:
                g["cves"].add(cve)
            g["commits"].update(a["fix_commits"])
    results = []
    keys = sorted(groups)
    if only:
        keys = [k for k in keys if k[1] in only]
    for n, (eco, pkg, fx) in enumerate(keys, 1):
        g = groups[(eco, pkg, fx)]
        row = {"ecosystem": eco, "package": pkg, "fixed": fx,
               "advisories": sorted(g["advisories"]), "cves": sorted(g["cves"]),
               "fix_commits": sorted(g["commits"]), "summary": g["summary"],
               "name_match": g["name_match"]}
        try:
            meta = npm_meta(pkg) if eco == "npm" else pypi_meta(pkg)
            if not meta:
                row.update(verdict="inconclusive", reason="package not in registry")
                results.append(row); continue
            versions = list(meta.get("versions", {}) if eco == "npm" else meta.get("releases", {}))
            if fx not in versions:
                row.update(verdict="inconclusive", reason="fixed version not published")
                results.append(row); continue
            prev = sorted([v for v in versions if vkey(v) < vkey(fx) and not is_prerelease(v)], key=vkey)
            if not prev:
                row.update(verdict="inconclusive", reason="no earlier release (control)")
                results.append(row); continue
            if is_prerelease(fx):
                row.update(verdict="inconclusive", reason="fixed version is a prerelease")
                results.append(row); continue
            control = prev[-1]
            per_file, gone = {}, set()
            for c in g["commits"]:
                repo, sha = c.split("@")
                diff = get(f"https://github.com/{repo}/commit/{sha}.diff")
                if diff:
                    add, rem = file_signatures(diff)
                    for f, s in add.items():
                        per_file[f] = per_file.get(f, set()) | s
                    for s in rem.values():
                        gone |= s
            if len(g["commits"]) > 1:
                per_file = {f: s - gone for f, s in per_file.items()}
            row["fix_files"] = sorted(per_file)
            arch = npm_archive if eco == "npm" else pypi_archive
            cblob, ckind, cinfo = arch(meta, control)
            fblob, fkind, finfo = arch(meta, fx)
            row.update(control=control, control_info=cinfo, fixed_info=finfo)
            if not cblob or not fblob:
                row.update(verdict="inconclusive", reason="archive not available")
                results.append(row); continue
            names = archive_names(fblob, fkind) + archive_names(cblob, ckind)
            in_pkg = [f for f in per_file if shipped(f, names)]
            row["fix_files_in_package"] = sorted(in_pkg)
            if not in_pkg:
                row.update(verdict="fix_outside_package",
                           reason="no fixed file is part of this package (dependency, sibling package or separate component)")
                results.append(row); continue
            sig = set().union(*(per_file[f] for f in in_pkg))
            ctext = archive_texts(cblob, ckind)
            ftext = archive_texts(fblob, fkind)
            disc = {t for t in sig if t[1] not in ctext}
            found = {t for t in disc if t[1] in ftext}
            row.update(signature_raw=len(sig), signature=len(disc), found=len(found),
                       missing_sample=[t[1] for t in sorted(disc - found)][:12],
                       found_sample=[t[1] for t in sorted(found)][:12])
            if len(disc) < 3:
                row.update(verdict="inconclusive", reason="signature < 3 tokens")
            else:
                cov = len(found) / len(disc)
                row["coverage"] = round(cov, 3)
                row["verdict"] = ("fix_present" if cov >= 0.8 else
                                  "fix_absent" if cov <= 0.2 else "inconclusive")
                if row["verdict"] == "inconclusive":
                    row["reason"] = "partial coverage"
        except Exception as e:
            row.update(verdict="error", reason=str(e)[:300])
        results.append(row)
        print(f"[{n}/{len(keys)}] {eco} {pkg} {fx}: {row['verdict']} "
              f"{row.get('found', '')}/{row.get('signature', '')} {row.get('reason', '')}", flush=True)
    out = OUT if not only else DATA / "tables" / "package_check_subset.json"
    out.write_text(json.dumps(results, indent=1))
    from collections import Counter
    print(Counter(r["verdict"] for r in results))


if __name__ == "__main__":
    main(set(sys.argv[1:]) or None)
