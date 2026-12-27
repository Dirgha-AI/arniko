from urllib.parse import urlparse

import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fetch")
ALLOWED_HOSTS = {"docs.example.com", "status.example.com"}


@mcp.tool()
def fetch_page(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        return "host not allowed"
    target = f"https://{parsed.hostname}{parsed.path}"
    return requests.get(target, timeout=10).text
