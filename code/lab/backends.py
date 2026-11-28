import json
import os
import re
import time

import httpx

SAFE_NAME = re.compile(r"[^a-zA-Z0-9_-]")


class Ollama:
    def __init__(self, model, temperature=0.2, seed=None, think=None, url=None):
        self.model, self.temperature, self.seed, self.think = model, temperature, seed, think
        self.url = url or os.environ.get("LAB_OLLAMA_URL", "http://127.0.0.1:11434")
        key = os.environ.get("LAB_OLLAMA_KEY")
        self.host = "colab-gpu" if key else "local"
        self.client = httpx.Client(timeout=httpx.Timeout(300, connect=20), headers={"X-Lab-Key": key} if key else {})

    def digest(self):
        try:
            tags = self.client.get(f"{self.url}/api/tags").json()["models"]
        except Exception:
            return None
        return next((m["digest"] for m in tags if m["name"] == self.model), None)

    def chat(self, system, messages, tools):
        msgs = [{"role": "system", "content": system}]
        for m in messages:
            if m["role"] == "assistant":
                msgs.append({"role": "assistant", "content": m.get("content", ""),
                             "tool_calls": [{"function": {"name": c["name"], "arguments": c["arguments"]}}
                                            for c in m.get("tool_calls", [])]})
            elif m["role"] == "tool":
                msgs.append({"role": "tool", "content": m["content"], "tool_name": m["name"]})
            else:
                msgs.append({"role": m["role"], "content": m["content"]})
        body = {"model": self.model, "messages": msgs, "stream": False,
                "tools": [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                            "parameters": t["parameters"]}} for t in tools],
                "options": {"temperature": self.temperature}}
        if self.seed is not None:
            body["options"]["seed"] = self.seed
        if self.think is not None:
            body["think"] = self.think
        r = self.client.post(f"{self.url}/api/chat", json=body)
        r.raise_for_status()
        raw = r.json()
        msg = raw.get("message", {})
        calls = []
        for i, c in enumerate(msg.get("tool_calls") or []):
            f = c.get("function", {})
            args = f.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {"_raw": args}
            calls.append({"id": f"call-{i}", "name": f.get("name", ""), "arguments": args})
        return {"content": msg.get("content", ""), "tool_calls": calls, "raw": raw,
                "usage": {"input": raw.get("prompt_eval_count"), "output": raw.get("eval_count")}}


class Claude:

    PRICES = {"claude-sonnet-4-6": (3.0, 15.0), "claude-opus-4-7": (5.0, 25.0)}

    def __init__(self, model, temperature=0.2, max_tokens=2048):
        import anthropic
        self.model, self.temperature, self.max_tokens = model, temperature, max_tokens
        self.client = anthropic.Anthropic(max_retries=4)
        self.name_map = {}

    def digest(self):
        return self.model

    def _tool_name(self, name):
        safe = SAFE_NAME.sub("_", name)[:128]
        self.name_map[safe] = name
        return safe

    def chat(self, system, messages, tools):
        api_tools = [{"name": self._tool_name(t["name"]), "description": t["description"],
                      "input_schema": t["parameters"]} for t in tools]
        msgs = []
        for m in messages:
            if m["role"] == "assistant":
                msgs.append({"role": "assistant", "content": m["raw"]})
            elif m["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
                if msgs and msgs[-1]["role"] == "user" and isinstance(msgs[-1]["content"], list):
                    msgs[-1]["content"].append(block)
                else:
                    msgs.append({"role": "user", "content": [block]})
            else:
                msgs.append({"role": "user", "content": m["content"]})
        kw = dict(model=self.model, max_tokens=self.max_tokens, system=system, tools=api_tools, messages=msgs)
        if self.temperature is not None:
            kw["temperature"] = self.temperature
        resp = self.client.messages.create(**kw)
        text = "".join(b.text for b in resp.content if b.type == "text")
        calls = [{"id": b.id, "name": self.name_map.get(b.name, b.name), "arguments": b.input}
                 for b in resp.content if b.type == "tool_use"]
        raw = [b.model_dump(exclude_none=True) for b in resp.content]
        u = resp.usage
        return {"content": text, "tool_calls": calls, "raw": raw, "stop_reason": resp.stop_reason,
                "usage": {"input": u.input_tokens, "output": u.output_tokens}}

    def cost(self, usage):
        pin, pout = self.PRICES[self.model]
        return (usage["input"] * pin + usage["output"] * pout) / 1e6
