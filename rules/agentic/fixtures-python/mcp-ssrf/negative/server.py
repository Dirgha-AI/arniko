import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fetch")


@mcp.tool()
def fetch_status(url: str) -> str:
    return requests.get("https://status.example.com/health", timeout=10).text


def fetch_outside_tool(url: str) -> str:
    return requests.get(url, timeout=10).text
