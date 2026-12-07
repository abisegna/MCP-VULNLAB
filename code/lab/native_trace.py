import json
import os
import time

import memtrace


def now():
    return round(time.monotonic_ns() / 1e6, 3)


def plain(x):
    return json.loads(json.dumps(x, default=str, ensure_ascii=False))


def no_upload():
    for key in ("LANGSMITH_TRACING", "LANGCHAIN_TRACING_V2", "LANGSMITH_API_KEY", "LANGCHAIN_API_KEY",
                "LANGSMITH_ENDPOINT", "LANGCHAIN_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT"):
        os.environ.pop(key, None)
    os.environ["LANGSMITH_TRACING"] = "false"


def langchain_tracer(sink):
    from langchain_core.tracers.base import BaseTracer

    def entry(run, stage):
        extra = run.extra or {}
        return {"source": "langchain", "object": "run", "stage": stage, "t": now(), "id": str(run.id),
                "parent_run_id": str(run.parent_run_id) if run.parent_run_id else None,
                "trace_id": str(run.trace_id), "run_type": run.run_type, "name": run.name,
                "start_time": str(run.start_time), "end_time": str(run.end_time) if run.end_time else None,
                "inputs": plain(run.inputs), "outputs": plain(run.outputs), "error": run.error,
                "events": plain(run.events), "tags": list(run.tags or []), "metadata": plain(extra.get("metadata")),
                "extra": plain({k: v for k, v in extra.items() if k != "metadata"})}

    class MemoryTracer(BaseTracer):
        def _persist_run(self, run):
            pass

        def _on_run_create(self, run):
            sink.append(entry(run, "start"))

        def _on_run_update(self, run):
            sink.append(entry(run, "end"))

    return MemoryTracer()


def agents_processor(sink):
    from agents.tracing import TracingProcessor

    class MemoryProcessor(TracingProcessor):
        def on_trace_start(self, trace):
            sink.append({"source": "agents_sdk", "stage": "start", "t": now(), **plain(trace.export() or {})})

        def on_trace_end(self, trace):
            sink.append({"source": "agents_sdk", "stage": "end", "t": now(), **plain(trace.export() or {})})

        def on_span_start(self, span):
            sink.append({"source": "agents_sdk", "stage": "start", "t": now(), **plain(span.export() or {})})

        def on_span_end(self, span):
            sink.append({"source": "agents_sdk", "stage": "end", "t": now(), **plain(span.export() or {})})

        def shutdown(self):
            pass

        def force_flush(self):
            pass

    return MemoryProcessor()


def agents_install(sink):
    from agents.tracing import set_trace_processors, set_tracing_disabled, setup
    from agents.tracing.provider import DefaultTraceProvider

    if setup.GLOBAL_TRACE_PROVIDER is None:
        setup.set_trace_provider(DefaultTraceProvider())
    os.environ.pop("OPENAI_AGENTS_DISABLE_TRACING", None)
    set_trace_processors([agents_processor(sink)])
    set_tracing_disabled(False)


def otel_settings():
    from pydantic_ai.models.instrumented import InstrumentationSettings
    provider = memtrace.install()
    provider.take()
    return InstrumentationSettings(tracer_provider=provider, include_content=True)


def otel_take(sink):
    if memtrace.PROVIDER is not None:
        sink.extend(dict(s, source="opentelemetry", object="span") for s in memtrace.PROVIDER.take())
