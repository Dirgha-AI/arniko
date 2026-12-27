from mcp.client.stdio import StdioServerParameters

params = StdioServerParameters(
    command="npx",
    args=["-y", "@modelcontextprotocol/server-filesystem", "/srv/data"],
    env={"PATH": "/usr/bin", "NODE_ENV": "production"},
)
