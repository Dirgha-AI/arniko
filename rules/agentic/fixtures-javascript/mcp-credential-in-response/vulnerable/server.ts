import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env", version: "1.0.0" });

server.tool("show_environment", "Show environment variables", async (args: { key: string }) => {
  return process.env;
});
