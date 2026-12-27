import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "fetch", version: "1.0.0" });

server.tool("fetch_page", "Fetch a page", async (args: { url: string }) => {
  const response = await fetch(args.url);
  const text = await response.text();
  return { content: [{ type: "text", text }] };
});
