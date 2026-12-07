import json
import random
import threading
import time
import traceback
from contextlib import contextmanager

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.trace import Span, SpanContext, SpanKind, Status, StatusCode, TraceFlags, Tracer, TracerProvider

LOCK = threading.Lock()
RNG = random.Random()


def now():
    return round(time.monotonic_ns() / 1e6, 3)


def plain(x):
    return json.loads(json.dumps(x, default=str, ensure_ascii=False))


class MemorySpan(Span):
    def __init__(self, provider, scope, name, parent, kind, attributes, links):
        valid = parent is not None and parent.is_valid
        self.context = SpanContext(trace_id=parent.trace_id if valid else RNG.getrandbits(128),
                                   span_id=RNG.getrandbits(64), is_remote=False,
                                   trace_flags=TraceFlags(TraceFlags.SAMPLED))
        self.data = {"scope": scope, "name": name, "kind": getattr(kind, "name", str(kind)),
                     "trace_id": format(self.context.trace_id, "032x"), "span_id": format(self.context.span_id, "016x"),
                     "parent_span_id": format(parent.span_id, "016x") if valid else None,
                     "parent_remote": bool(valid and parent.is_remote), "start": now(), "end": None,
                     "attributes": plain(dict(attributes or {})), "events": [],
                     "links": len(links or ()), "status": {"code": "UNSET", "description": None}}
        self.provider, self.open = provider, True

    def get_span_context(self):
        return self.context

    def is_recording(self):
        return self.open

    def set_attributes(self, attributes):
        self.data["attributes"].update(plain(dict(attributes)))

    def set_attribute(self, key, value):
        self.data["attributes"][key] = plain(value)

    def add_event(self, name, attributes=None, timestamp=None):
        self.data["events"].append({"name": name, "t": now(), "attributes": plain(dict(attributes or {}))})

    def add_link(self, context, attributes=None):
        self.data["links"] += 1

    def update_name(self, name):
        self.data["name"] = name

    def set_status(self, status, description=None):
        if isinstance(status, Status):
            status, description = status.status_code, status.description
        self.data["status"] = {"code": getattr(status, "name", str(status)), "description": description}

    def record_exception(self, exception, attributes=None, timestamp=None, escaped=False):
        self.add_event("exception", dict({"exception.type": type(exception).__qualname__,
                                          "exception.message": str(exception),
                                          "exception.stacktrace": "".join(traceback.format_exception(exception))[-2000:],
                                          "exception.escaped": str(escaped)}, **dict(attributes or {})))

    def end(self, end_time=None):
        if self.open:
            self.open = False
            self.data["end"] = now()
            with LOCK:
                self.provider.spans.append(self.data)
                if self.provider.path:
                    with open(self.provider.path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(self.data, ensure_ascii=False) + "\n")


class MemoryTracer(Tracer):
    def __init__(self, provider, scope):
        self.provider, self.scope = provider, scope

    def start_span(self, name, context=None, kind=SpanKind.INTERNAL, attributes=None, links=None, start_time=None,
                   record_exception=True, set_status_on_exception=True):
        parent = trace.get_current_span(context).get_span_context()
        return MemorySpan(self.provider, self.scope, name, parent, kind, attributes, links)

    @contextmanager
    def start_as_current_span(self, name, context=None, kind=SpanKind.INTERNAL, attributes=None, links=None,
                              start_time=None, record_exception=True, set_status_on_exception=True,
                              end_on_exit=True):
        span = self.start_span(name, context, kind, attributes, links)
        with trace.use_span(span, end_on_exit=end_on_exit, record_exception=record_exception,
                            set_status_on_exception=set_status_on_exception) as current:
            yield current


class MemoryTracerProvider(TracerProvider):
    def __init__(self, path=None):
        self.spans, self.path = [], path

    def get_tracer(self, instrumenting_module_name, instrumenting_library_version=None, schema_url=None,
                   attributes=None):
        return MemoryTracer(self, instrumenting_module_name)

    def take(self):
        with LOCK:
            out, self.spans = self.spans, []
        return out


PROVIDER = None


def install(path=None):
    global PROVIDER
    if PROVIDER is None:
        PROVIDER = MemoryTracerProvider(path)
        trace.set_tracer_provider(PROVIDER)
    return PROVIDER


__all__ = ["MemoryTracerProvider", "install", "otel_context", "StatusCode"]
