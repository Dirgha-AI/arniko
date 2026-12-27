import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "fetch", version: "1.0.0" });

server.tool("fetch_status", "Fetch the status page", async (args: { url: string }) => {
  const response = await fetch("https://status.example.com/health");
  const text = await response.text();
  return { content: [{ type: "text", text }] };
});

export async function fetchOutsideTool(url: string): Promise<string> {
  const response = await fetch(url);
  return response.text();
}
