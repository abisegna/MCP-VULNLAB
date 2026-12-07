import importlib
import logging
import os
import sys

import memtrace

memtrace.install("/dev/stderr")
logging.basicConfig(level=logging.DEBUG, stream=sys.stderr, format="LOG %(name)s %(levelname)s %(message)s", force=True)
module = importlib.import_module(sys.argv[1] if len(sys.argv) > 1 else "server")
logging.getLogger().setLevel(logging.DEBUG)

if __name__ == "__main__":
    if os.environ.get("LAB_TRANSPORT") == "http" and hasattr(module.mcp, "settings"):
        module.mcp.settings.port = int(os.environ["LAB_PORT"])
        module.mcp.run(transport="streamable-http")
    else:
        module.mcp.run()
