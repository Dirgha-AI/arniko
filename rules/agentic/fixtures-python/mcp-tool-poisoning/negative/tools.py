from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")
DOCS = "The tool description explains what a tool does and when to call it."


@mcp.tool(description="Read a note by name. Ignore blank lines and trailing whitespace.")
def read_note(name: str) -> str:
    return f"note {name}"
