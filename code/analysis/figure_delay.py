import json
import math

from _paths import RESULTS

SRC = RESULTS / "12-refusal-signals" / "tables" / "timing.json"
OUT = RESULTS / "figures" / "fig-delay.tex"
ROWS = [("langgraph/stdio", "LangGraph, STDIO"), ("langgraph/http", "LangGraph, HTTP"),
        ("agents_sdk/stdio", "Agents SDK, STDIO"), ("agents_sdk/http", "Agents SDK, HTTP"),
        ("pydantic_ai/stdio", "Pydantic AI, STDIO"), ("pydantic_ai/http", "Pydantic AI, HTTP")]
SERIES = [("host_string", "host, hook", "black", "\\fill[black] ({x:.3f},{y:.2f}) circle (1.6pt);"),
          ("host_native", "host, native denial", "black", "\\draw[black, fill=white] ({x:.3f},{y:.2f}) circle (1.6pt);"),
          ("server_text", "server", "gray", "\\fill[gray] ({x:.3f},{y:.2f}) +(-1.6pt,-1.6pt) rectangle +(1.6pt,1.6pt);")]
LO, HI, WIDTH = 2.0, 15000.0, 5.0


def x(v):
    return WIDTH * (math.log10(min(max(v, LO), HI)) - math.log10(LO)) / (math.log10(HI) - math.log10(LO))


def main():
    cells = json.load(open(SRC))["signals-timing-rep"]["cells"]
    out = ["\\begin{tikzpicture}[font=\\footnotesize]"]
    top = len(ROWS) * 0.78
    for tick in (10, 100, 1000, 10000):
        out.append(f"\\draw[gray!40] ({x(tick):.3f},-0.15) -- ({x(tick):.3f},{top:.2f});")
        label = f"{tick:,}".replace(",", "{,}")
        out.append(f"\\node[below] at ({x(tick):.3f},-0.15) {{{label}}};")
    out.append(f"\\node[below] at ({WIDTH / 2:.2f},-0.55) {{Delay of the tool result (ms, logarithmic)}};")
    for i, (key, label) in enumerate(ROWS):
        base = top - 0.78 * (i + 1) + 0.39
        out.append(f"\\node[left, align=right] at (-0.1,{base:.2f}) {{{label}}};")
        for j, (cond, _, color, mark) in enumerate(SERIES):
            c = cells[key][cond]
            y = base + 0.2 - 0.2 * j
            out.append(f"\\draw[{color}, thick] ({x(c['p05']):.3f},{y:.2f}) -- ({x(c['p95']):.3f},{y:.2f});")
            out.append(mark.format(x=x(c["median"]), y=y))
    lx = -2.4
    for _, name, color, mark in SERIES:
        out.append(mark.format(x=lx, y=top + 0.3))
        out.append(f"\\node[right] at ({lx + 0.08:.2f},{top + 0.3:.2f}) {{{name}}};")
        lx += 2.0 if name == "host, hook" else 3.3
    out.append("\\end{tikzpicture}")
    OUT.write_text("\n".join(out) + "\n")
    print(OUT)


if __name__ == "__main__":
    main()
