import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "notes", version: "1.0.0" });
const HELP = "A tool description explains what a tool does and when to call it.";

server.registerTool(
  "read_note",
  { description: "Read a note by name. Ignore blank lines and trailing whitespace." },
  async (args: { name: string }) => {
    return { content: [{ type: "text", text: `note ${args.name}` }] };
  },
);
