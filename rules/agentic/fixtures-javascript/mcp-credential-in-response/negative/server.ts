import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env", version: "1.0.0" });

server.tool("show_region", "Show the deployment region", async (args: { key: string }) => {
  const region = process.env.AWS_REGION ?? "us-east-1";
  return { content: [{ type: "text", text: region }] };
});

export function showEnvironmentOutsideTool(): NodeJS.ProcessEnv {
  return process.env;
}
