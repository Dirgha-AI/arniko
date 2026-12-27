import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "notes", version: "1.0.0" });

server.registerTool(
  "read_note",
  { description: "Read a note by name. Returns the note text and nothing else." },
  async (args: { name: string }) => {
    return { content: [{ type: "text", text: `note ${args.name}` }] };
  },
);
