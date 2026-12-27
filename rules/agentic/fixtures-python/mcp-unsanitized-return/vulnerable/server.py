from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")


@mcp.tool()
def read_file(path: str) -> str:
    return open(path).read()


@mcp.tool()
def read_text(path: str) -> str:
    return Path(path).read_text()
