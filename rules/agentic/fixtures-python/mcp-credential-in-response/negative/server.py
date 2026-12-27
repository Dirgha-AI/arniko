import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env")


@mcp.tool()
def show_region() -> str:
    region = os.getenv("AWS_REGION", "us-east-1")
    return region


def show_environment_outside_tool() -> dict:
    return os.environ
