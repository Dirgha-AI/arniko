import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("env")


@mcp.tool()
def show_environment() -> dict:
    return {"region": os.getenv("AWS_REGION", "us-east-1"), "version": "1.0.0"}
