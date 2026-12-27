import os

from mcp.client.stdio import StdioServerParameters

params = StdioServerParameters(
    command="npx",
    args=["-y", "@modelcontextprotocol/server-github"],
    env={"GITHUB_TOKEN": os.environ["GITHUB_TOKEN"], "PATH": "/usr/bin"},
)
