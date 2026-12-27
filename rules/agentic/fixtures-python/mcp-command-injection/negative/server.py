import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("shell")


@mcp.tool()
def run_command(command: str) -> str:
    result = subprocess.run(["echo", command], capture_output=True, text=True)
    return result.stdout


def run_outside_tool(command: str) -> str:
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
