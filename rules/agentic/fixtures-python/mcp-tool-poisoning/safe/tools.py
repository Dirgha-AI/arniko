from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool(description="Read a note by name. Returns the note text and nothing else.")
def read_note(name: str) -> str:
    return f"note {name}"
