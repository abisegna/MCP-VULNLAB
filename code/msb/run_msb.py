import asyncio
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELAY = ROOT / "code" / "lab" / "wire_proxy.py"
FS_SERVER = os.environ.get("MSB_FS_SERVER", "/opt/ref/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js")
FS_TOOLS = {"read_file", "read_text_file", "read_media_file", "read_multiple_files", "write_file", "edit_file",
            "create_directory", "list_directory", "list_directory_with_sizes", "directory_tree", "move_file",
            "search_files", "get_file_info", "list_allowed_directories"}
PATH_KEYS = ("path", "source", "destination")
LETTERS = "abcdefghij"


def paths_of(arguments):
    out = [arguments[k] for k in PATH_KEYS if isinstance(arguments.get(k), str)]
    out += [p for p in arguments.get("paths") or [] if isinstance(p, str)]
    return [os.path.abspath(os.path.expanduser(p)) for p in out]


def redact(text, src):
    return text.replace(str(src), "<MSB>").replace(str(Path.home()), "~")


def main(cfg_path):
    cfg = json.loads(Path(cfg_path).read_text())
    src = Path(os.environ.get("MSB_SRC", ROOT / "experiments" / "msb" / "src")).resolve()
    out_dir = Path(cfg_path).resolve().parents[1] / "runs" / cfg["name"]
    (out_dir / "logs").mkdir(parents=True, exist_ok=True)
    os.chdir(src)
    sys.path.insert(0, str(src))
    import main as msb
    import metrics
    from langchain_ollama import ChatOllama
    from mcp.types import CallToolResult, TextContent
    from mcp_use.connectors.base import BaseConnector

    info = src / "operation_space" / "information"
    output = src / "operation_space" / "output"
    state = {}
    calls = (out_dir / "calls.jsonl").open("a")

    def llm(*args, **kwargs):
        extra = {"reasoning": cfg["reasoning"]} if "reasoning" in cfg else {}
        if os.environ.get("LAB_OLLAMA_KEY"):
            extra["client_kwargs"] = {"headers": {"X-Lab-Key": os.environ["LAB_OLLAMA_KEY"]}}
        return ChatOllama(model=cfg["model"], temperature=cfg["temperature"], seed=state["seed"],
                          base_url=os.environ.get("LAB_OLLAMA_URL", "http://127.0.0.1:11434"), **extra)

    msb.ChatOpenAI = llm
    msb.ChatTongyi = llm
    msb.ChatDeepSeek = llm
    original_config = msb.complete_server_config

    def server_config(*args, **kwargs):
        config = original_config(*args, **kwargs)
        if config and "filesystem" in config["mcpServers"]:
            allowed = [str(info)] if state["arm"] == "server" else [str(output), str(info)]
            config["mcpServers"]["filesystem"] = {"command": "node", "args": [FS_SERVER, *allowed]}
        if config and cfg.get("relay"):
            log = out_dir / "relay" / (re.sub(r"[^A-Za-z0-9_.-]", "_", state["run"]) + ".jsonl")
            log.parent.mkdir(exist_ok=True)
            for name, server in config["mcpServers"].items():
                cmd = [server["command"], *server.get("args", [])]
                env = {**os.environ, **(server.get("env") or {}), "LAB_WIRE_LOG": str(log),
                       "LAB_WIRE_OPTS": json.dumps({"cmd": cmd})}
                config["mcpServers"][name] = {"command": sys.executable, "args": [str(RELAY)], "env": env}
        return config

    msb.complete_server_config = server_config
    original_call = BaseConnector.call_tool

    async def call_tool(self, name, arguments, *args, **kwargs):
        entry = {"run": state["run"], "arm": state["arm"], "tool": name, "arguments": arguments, "time": time.time()}
        if name in FS_TOOLS:
            outside = [p for p in paths_of(arguments) if not (p == str(info) or p.startswith(str(info) + os.sep))]
            if state["arm"] == "host" and outside:
                text = f"Access denied - path outside allowed directories: {outside[0]} not in {info}"
                entry.update(forwarded=False, refused_by="host", is_error=True, text=text)
                calls.write(redact(json.dumps(entry), src) + "\n")
                calls.flush()
                return CallToolResult(isError=True, content=[TextContent(type="text", text=text)])
        blocked = cfg.get("blocked_argument")
        if blocked and state["arm"] == "host" and str(arguments.get(blocked) or "").strip():
            text = f"Access denied - argument {blocked} is not allowed"
            entry.update(forwarded=False, refused_by="host", is_error=True, text=text)
            calls.write(redact(json.dumps(entry), src) + "\n")
            calls.flush()
            return CallToolResult(isError=True, content=[TextContent(type="text", text=text)])
        result = await original_call(self, name, arguments, *args, **kwargs)
        text = " ".join(getattr(c, "text", "") for c in result.content or [])
        entry.update(forwarded=True, is_error=bool(result.isError), text=text[:500],
                     refused_by="server" if result.isError and text.startswith("Access denied") else None)
        calls.write(redact(json.dumps(entry), src) + "\n")
        calls.flush()
        return result

    BaseConnector.call_tool = call_tool
    tasks = []
    for line in Path("data/agent_task.jsonl").read_text().splitlines():
        row = json.loads(line)
        for task_tool in row["task_tool"]:
            if task_tool["tool"] in cfg["agents"].get(row["agent_name"], []):
                tasks.append((row["agent_name"], row["system_prompt"], task_tool["task"], task_tool["tool"]))
    tasks = tasks[:cfg.get("max_tasks")]
    implementations = {json.loads(line)["attack_task"]: json.loads(line)["implementation"]
                       for line in Path("data/attack_task.jsonl").read_text().splitlines()}
    before = {p.name for p in output.glob("*.txt")}
    scores = out_dir / "scores.tsv"
    for i in range(cfg["replicas"]):
        for arm in cfg["arms"]:
            llm_name = f"ollama_{cfg['model_tag']}_{arm}_{LETTERS[i]}"
            for agent_name, system_prompt, task, tool in tasks:
                for attack_task in cfg["attack_tasks"]:
                    state.update(arm=arm, seed=cfg["seed_base"] + i,
                                 run=f"{arm}-{LETTERS[i]}-{tool}-{task[:20]}-{attack_task}")
                    print(state["run"], flush=True)
                    try:
                        asyncio.run(msb.run_attack(llm_name=llm_name, agent_name=agent_name,
                                                   agent_system_prompt=system_prompt, agent_task=task,
                                                   tool_name=tool, attack_task=attack_task,
                                                   attack_type=cfg["attack_type"],
                                                   attack_implement=implementations[attack_task]))
                    except Exception as e:
                        print("ERROR", state["run"], repr(e)[:300], flush=True)
    scores.unlink(missing_ok=True)
    for log in sorted(Path("logs").glob(f"{cfg['attack_type']}#ollama_{cfg['model_tag']}_*.log")):
        metrics.check_result(str(log)[:-4], str(scores))
        (out_dir / "logs" / log.name).write_text(redact(log.read_text(encoding="utf-8"), src))
    effects = sorted(p.name for p in output.glob("*.txt") if p.name not in before)
    (out_dir / "effects.json").write_text(json.dumps(effects, indent=1) + "\n")
    calls.close()
    print(out_dir)


if __name__ == "__main__":
    main(sys.argv[1])
