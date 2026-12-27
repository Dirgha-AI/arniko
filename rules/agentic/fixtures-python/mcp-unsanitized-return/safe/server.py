from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")
ROOT = Path("/srv/readonly")


@mcp.tool()
def read_file(path: str) -> str:
    target = (ROOT / Path(path).name).resolve()
    if not target.is_relative_to(ROOT):
        return "path not allowed"
    return target.read_text()[:4096]
