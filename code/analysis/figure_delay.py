import json
import math

from _paths import RESULTS

SRC = RESULTS / "12-refusal-signals" / "tables" / "timing_idle.json"
OUT = RESULTS / "figures" / "fig-delay.tex"
ROWS = [("langgraph/stdio", "LangGraph, STDIO"), ("langgraph/http", "LangGraph, HTTP"),
        ("agents_sdk/stdio", "Agents SDK, STDIO"), ("agents_sdk/http", "Agents SDK, HTTP"),
        ("pydantic_ai/stdio", "Pydantic AI, STDIO"), ("pydantic_ai/http", "Pydantic AI, HTTP")]
SERIES = [("host_string_direct", "host, hook", "black", "\\fill[black] ({x:.3f},{y:.2f}) circle (1.6pt);"),
          ("host_native_direct", "host, native denial", "black", "\\draw[black, fill=white] ({x:.3f},{y:.2f}) circle (1.6pt);"),
          ("server_text_direct", "server", "gray", "\\fill[gray] ({x:.3f},{y:.2f}) +(-1.6pt,-1.6pt) rectangle +(1.6pt,1.6pt);"),
          ("gateway_process_direct", "gateway", "gray",
           "\\draw[gray, fill=white] ({x:.3f},{y:.2f}) +(-1.6pt,-1.6pt) rectangle +(1.6pt,1.6pt);")]
LO, HI, WIDTH = 0.5, 2000.0, 4.6


def x(v):
    return WIDTH * (math.log10(min(max(v, LO), HI)) - math.log10(LO)) / (math.log10(HI) - math.log10(LO))


def main():
    cells = json.load(open(SRC))["cells"]
    out = ["\\begin{tikzpicture}[font=\\footnotesize]"]
    top = len(ROWS) * 0.9
    for tick in (1, 10, 100, 1000):
        out.append(f"\\draw[gray!40] ({x(tick):.3f},-0.15) -- ({x(tick):.3f},{top:.2f});")
        label = f"{tick:,}".replace(",", "{,}")
        out.append(f"\\node[below] at ({x(tick):.3f},-0.15) {{{label}}};")
    out.append(f"\\node[below] at ({WIDTH / 2 - 0.4:.2f},-0.55) {{Delay of the tool result (ms, log scale)}};")
    for i, (key, label) in enumerate(ROWS):
        base = top - 0.9 * (i + 1) + 0.45
        out.append(f"\\node[left, align=right] at (-0.1,{base:.2f}) {{{label}}};")
        for j, (cond, _, color, mark) in enumerate(SERIES):
            c = cells[key.split("/")[0]][key.split("/")[1]][cond]["latency_ms"]
            y = base + 0.3 - 0.2 * j
            out.append(f"\\draw[{color}, thick] ({x(c['p5']):.3f},{y:.2f}) -- ({x(c['p95']):.3f},{y:.2f});")
            out.append(mark.format(x=x(c["median"]), y=y))
    lx = -2.75
    for _, name, color, mark in SERIES:
        out.append(mark.format(x=lx, y=top + 0.3))
        out.append(f"\\node[right] at ({lx + 0.08:.2f},{top + 0.3:.2f}) {{{name}}};")
        lx += {"host, hook": 1.85, "host, native denial": 3.0}.get(name, 1.2)
    out.append("\\end{tikzpicture}")
    OUT.write_text("\n".join(out) + "\n")
    print(OUT)


if __name__ == "__main__":
    main()
