import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("shell")
ALLOWED = {"uptime": ["uptime"], "date": ["date"]}


@mcp.tool()
def run_command(command: str) -> str:
    argv = ALLOWED.get(command)
    if argv is None:
        return "unsupported command"
    result = subprocess.run(argv, shell=False, capture_output=True, text=True)
    return result.stdout
