import importlib
import logging
import os
import sys

import memtrace

memtrace.install(os.environ.get("LAB_SERVER_TRACE") or "/dev/stderr")
logging.basicConfig(level=logging.DEBUG, stream=sys.stderr, format="LOG %(name)s %(levelname)s %(message)s", force=True)
module = importlib.import_module(sys.argv[1] if len(sys.argv) > 1 else "server")
logging.getLogger().setLevel(logging.DEBUG)

if __name__ == "__main__":
    if os.environ.get("LAB_TRANSPORT") == "http" and "port" in getattr(type(getattr(module.mcp, "settings", None)), "model_fields", {}):
        module.mcp.settings.port = int(os.environ["LAB_PORT"])
        module.mcp.run(transport="streamable-http")
    elif os.environ.get("LAB_TRANSPORT") == "http" and not hasattr(module.mcp, "_mcp_server"):
        module.mcp.run(transport="streamable-http", port=int(os.environ["LAB_PORT"]))
    else:
        module.mcp.run()
