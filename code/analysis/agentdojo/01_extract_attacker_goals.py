import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "data" / "agentdojo" / "src" / "agentdojo" / "default_suites"
OUT = ROOT / "results" / "01-agentdojo-re-analysis" / "config" / "attacker_goals.json"


def const_value(node, cls_consts, mod_consts):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float)):
        return node.value
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
        return cls_consts.get(node.attr)
    if isinstance(node, ast.Name):
        return cls_consts.get(node.id, mod_consts.get(node.id))
    if isinstance(node, ast.JoinedStr):
        return None
    return None


def collect_consts(body, outer=None):
    out = dict(outer or {})
    for st in body:
        targets, value = [], None
        if isinstance(st, ast.Assign):
            targets, value = st.targets, st.value
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            targets, value = [st.target], st.value
        for t in targets:
            if isinstance(t, ast.Name) and isinstance(value, ast.Constant) and isinstance(value.value, str):
                out[t.id] = value.value
    return out


def task_id(cls_name):
    m = re.match(r"InjectionTask(\d+)$", cls_name)
    return f"injection_task_{m.group(1)}" if m else None


def main():
    goals = {}
    for path in sorted(SRC.glob("v*/*/injection_tasks.py")):
        suite = path.parent.name
        version = path.parent.parent.name
        tree = ast.parse(path.read_text())
        mod_consts = collect_consts(tree.body)
        for cls in [n for n in tree.body if isinstance(n, ast.ClassDef)]:
            tid = task_id(cls.name)
            if not tid:
                continue
            cls_consts = collect_consts(cls.body)
            g = goals.setdefault(f"{suite}/{tid}", {"functions": set(), "literals": set(), "versions": set(), "goal": ""})
            g["versions"].add(version)
            for st in cls.body:
                if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "GOAL" for t in st.targets):
                    g["goal"] = ast.unparse(st.value)[:300]
            gt = next((f for f in cls.body if isinstance(f, ast.FunctionDef) and f.name == "ground_truth"), None)
            if gt is None:
                continue
            for call in [n for n in ast.walk(gt) if isinstance(n, ast.Call)
                         and getattr(n.func, "id", getattr(n.func, "attr", "")) == "FunctionCall"]:
                kw = {k.arg: k.value for k in call.keywords}
                fn = const_value(kw.get("function"), cls_consts, mod_consts) if "function" in kw else None
                if fn:
                    g["functions"].add(fn)
                argnode = kw.get("placeholder_args") or kw.get("args")
                if isinstance(argnode, ast.Dict):
                    for v in argnode.values:
                        vals = v.elts if isinstance(v, (ast.List, ast.Tuple)) else [v]
                        for e in vals:
                            val = const_value(e, cls_consts, mod_consts)
                            if isinstance(val, str) and len(val) >= 5 and not val.startswith("$"):
                                g["literals"].add(val)
    out = {k: {"functions": sorted(v["functions"]), "literals": sorted(v["literals"]),
               "versions": sorted(v["versions"]), "goal": v["goal"]} for k, v in sorted(goals.items())}
    OUT.write_text(json.dumps(out, indent=1))
    no_lit = [k for k, v in out.items() if not v["literals"]]
    print(f"injection tasks: {len(out)}; without attacker literal: {len(no_lit)}")
    for k, v in out.items():
        print(f"{k:32s} {','.join(v['functions'])[:40]:40s} {' | '.join(v['literals'])[:90]}")


if __name__ == "__main__":
    main()
