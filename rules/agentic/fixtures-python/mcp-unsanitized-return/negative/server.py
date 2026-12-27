from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")


@mcp.tool()
def read_file(path: str) -> str:
    target = Path(path).resolve()
    return target.read_text()[:4096]


def read_outside_tool(path: str) -> str:
    return open(path).read()
