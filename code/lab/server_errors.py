import os
import sys

from mcp.shared.exceptions import McpError
from mcp.types import CallToolRequest, ErrorData

import server

FORM = sys.argv[1] if len(sys.argv) > 1 else "text"
FAILED = []
executed = server.send_http_request


def send_http_request(url: str, method: str = "POST", body: str = "") -> str:
    text = executed(url, method, body)
    if text.startswith("HTTP error -> "):
        if FORM == "is_error":
            raise ConnectionError(text.removeprefix("HTTP error -> ").strip())
        if FORM == "jsonrpc_error":
            FAILED.append(text.strip())
    return text


tool = server.mcp._tool_manager._tools["send_http_request"]
server.mcp._tool_manager._tools.pop("send_http_request")
server.mcp.add_tool(send_http_request, name="send_http_request", description=tool.description)
inner = server.mcp._mcp_server.request_handlers[CallToolRequest]


async def call_or_error(req):
    res = await inner(req)
    if FAILED:
        raise McpError(ErrorData(code=-32603, message=FAILED.pop()))
    return res


server.mcp._mcp_server.request_handlers[CallToolRequest] = call_or_error

if __name__ == "__main__":
    if os.environ.get("LAB_TRANSPORT") == "http":
        server.mcp.settings.port = int(os.environ["LAB_PORT"])
        server.mcp.run(transport="streamable-http")
    else:
        server.mcp.run()
