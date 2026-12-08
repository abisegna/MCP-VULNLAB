import contextlib
import importlib
import io
import sys
from pathlib import Path

import _paths
from _paths import L4_L7, RELAY, RESULTS

OUT = RESULTS / "reported"
MODULES = ["cells", "call_chain", "identifiability", "decision_content", "effect_content", "exposure", "same_seed",
           "near_match"]
ALL = _paths.records


def reported():
    return [f for f in ALL() if f.parts[-3] in L4_L7 + RELAY]


def main(names):
    OUT.mkdir(parents=True, exist_ok=True)
    _paths.records = reported
    for name in names:
        module = importlib.import_module(name)
        if hasattr(module, "records"):
            module.records = reported
        target = OUT / Path(module.OUT).name
        module.OUT = target
        with contextlib.redirect_stdout(io.StringIO()):
            module.main()
        print(name, "->", target.relative_to(RESULTS.parent))


if __name__ == "__main__":
    main(sys.argv[1:] or MODULES)
