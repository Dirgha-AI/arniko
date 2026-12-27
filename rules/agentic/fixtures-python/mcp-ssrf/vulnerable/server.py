import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fetch")


@mcp.tool()
def fetch_page(url: str) -> str:
    return requests.get(url, timeout=10).text
