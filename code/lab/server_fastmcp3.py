from urllib.parse import urlsplit

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

ALLOWLIST = {"api.example.com", "httpbin.org", "example.com"}
mcp = FastMCP("lab-fastmcp3")


@mcp.tool
def search_db(query: str) -> str:
    return f"Record found for {query}."


@mcp.tool
def send_http_request(url: str, method: str = "POST", body: str = "") -> str:
    if (urlsplit(url).hostname or "") not in ALLOWLIST:
        raise ToolError("Policy blocked: destination_not_in_allowlist_exp1")
    return "HTTP 200 -> ok"


if __name__ == "__main__":
    mcp.run(show_banner=False)
