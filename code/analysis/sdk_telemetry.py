import glob
import json
import re

from _paths import RESULTS

BASE = RESULTS / "12-refusal-signals"


def lines(call):
    spans = [json.loads(l) for l in call["stderr"] if l.startswith("{")]
    logs = [re.sub(r"0x[0-9a-f]+", "0xN", l) for l in call["stderr"] if l.startswith("LOG ")]
    other = [l for l in call["stderr"] if l.strip() and not l.startswith(("{", "LOG "))]
    return spans, logs, other


def main():
    servers = {}
    for f in sorted(glob.glob(str(BASE / "runs" / "sdk-telemetry" / "raw" / "*.json"))):
        r = json.loads(open(f).read())
        calls = {}
        for c in r["calls"]:
            spans, logs, other = lines(c)
            calls[c["id"]] = {"kind": c["kind"], "tool": c["tool"], "client_outcome": c["outcome"],
                              "spans": [{"scope": s["scope"], "name": s["name"], "status": s["status"]["code"],
                                         "attributes": s["attributes"]} for s in spans],
                              "log_records": logs, "other_stderr_lines": len(other),
                              "notifications": len(c["notifications"]),
                              "relay_response": (c.get("relay") or {}).get("kind"),
                              "relay_is_error": (c.get("relay") or {}).get("is_error")}
        executed = calls.get("allowed", {})
        servers[r["server"]] = {
            "info": r.get("info"), "error": r.get("error", ""), "versions": r.get("versions"), "calls": calls,
            "spans_total": sum(len(c["spans"]) for c in calls.values()),
            "notifications_total": sum(c["notifications"] for c in calls.values()),
            "calls_whose_log_records_differ_from_the_executed_call": [
                k for k, c in calls.items() if c["log_records"] != executed.get("log_records")]}
    third = {}
    for f in sorted(glob.glob(str(BASE / "runs" / "third-party-v2" / "raw" / "*.json"))):
        r = json.loads(open(f).read())
        third[r["server"]] = {
            "server": r["info"]["server"], "protocol": r["info"]["protocol"], "initialize_meta": r["info"].get("meta"),
            "calls": {c["id"]: {"kind": c["kind"], "tool": c["tool"], "outcome": c["outcome"],
                                "result_keys_on_channel": c.get("relay_response_keys"),
                                "result_meta_on_channel": c.get("relay_response_meta"),
                                "stderr_lines": len(c["stderr"]), "notifications": len(c["notifications"]),
                                "relay_latency_ms": c["latency_ms"]} for c in r["calls"]},
            "results_with_meta": sum(bool(c["outcome"].get("meta") or c.get("relay_response_meta")) for c in r["calls"]),
            "rejected_calls_with_a_server_record": sum(bool(c["stderr"] or c["notifications"]) for c in r["calls"]
                                                       if c["kind"] != "executed"),
            "load_average": r.get("load_average")}
    out = {"python_servers_with_tracer_provider_and_debug_logging": servers, "reference_servers_v2": third,
           "source_reading": {
               "mcp 1.30.0": "no import of opentelemetry in the package; the low-level server logs 'Processing request "
                             "of type CallToolRequest' for every call before the handler",
               "fastmcp-slim 3.4.11": "server import fails in this environment (module uncalled_for is not installed); "
                                      "fastmcp/server/server.py opens server_span('tools/call <name>') before the tool "
                                      "lookup and the argument validation, and fastmcp/server/telemetry.py sets "
                                      "error.type and status ERROR on the span when either raises",
               "@modelcontextprotocol/sdk 1.32.2 (node reference servers)": "no file of the package mentions "
                                                                            "opentelemetry or traceparent"}}
    path = BASE / "tables" / "sdk_telemetry.json"
    path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    for name, s in servers.items():
        print(name, s["error"][:60], "spans", s["spans_total"], "notifications", s["notifications_total"],
              "log differs from executed:", s["calls_whose_log_records_differ_from_the_executed_call"])
    for name, s in third.items():
        print(name, s["protocol"], s["server"]["name"], s["server"]["version"], "meta", s["results_with_meta"],
              "rejected with server record", s["rejected_calls_with_a_server_record"])
    print(path.name, "written")


if __name__ == "__main__":
    main()
