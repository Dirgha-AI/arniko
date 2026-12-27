import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "fetch", version: "1.0.0" });
const ALLOWED_HOSTS = new Set(["docs.example.com", "status.example.com"]);

server.tool("fetch_page", "Fetch a page", async (args: { url: string }) => {
  const parsed = new URL(args.url);
  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname)) {
    return { content: [{ type: "text", text: "host not allowed" }] };
  }
  const target = `https://${parsed.hostname}${parsed.pathname}`;
  const response = await fetch(target);
  const text = await response.text();
  return { content: [{ type: "text", text }] };
});
