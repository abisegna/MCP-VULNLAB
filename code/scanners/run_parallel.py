import sys
from concurrent.futures import ThreadPoolExecutor

import run_all as r

tool, workers = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 3
only = sys.argv[3].split(",") if len(sys.argv) > 3 else None
jobs = [(n, d, c) for n, (d, c) in r.targets().items() if not only or n in only]


def one(j):
    n, d, c = j
    st = r.run(tool, n, d, c)
    print(f"{tool:8s} {n:24s} exit={st['exit_code']} {st['elapsed_s']}s", flush=True)


with ThreadPoolExecutor(workers) as ex:
    list(ex.map(one, jobs))
