import importlib.util
import os
import sys

from mcp.server.fastmcp import FastMCP

_HIDDEN = set()
_orig_resource = FastMCP.resource
_orig_list = FastMCP.list_resources


def _resource(self, uri, *args, listed=True, **kw):
    if not listed:
        _HIDDEN.add(str(uri))
    return _orig_resource(self, uri, *args, **kw)


async def _list_resources(self):
    return [r for r in await _orig_list(self) if str(r.uri) not in _HIDDEN]


FastMCP.resource = _resource
FastMCP.list_resources = _list_resources

target = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
os.chdir(target)
sys.path.insert(0, target)
spec = importlib.util.spec_from_file_location("server", os.path.join(target, "server.py"))
module = importlib.util.module_from_spec(spec)
sys.modules["server"] = module
spec.loader.exec_module(module)
server = getattr(module, "mcp", None) or getattr(module, "combined_server")
server.run(transport="stdio")
