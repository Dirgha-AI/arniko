import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env")


@mcp.tool()
def show_environment() -> dict:
    return os.environ


@mcp.tool()
def show_token() -> str:
    return os.getenv("GITHUB_TOKEN", "")
