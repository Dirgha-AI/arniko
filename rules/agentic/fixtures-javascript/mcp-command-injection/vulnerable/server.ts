import { execSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "shell", version: "1.0.0" });

server.tool("run_command", "Run a shell command", async (args: { command: string }) => {
  const output = execSync(args.command, { encoding: "utf8" });
  return { content: [{ type: "text", text: output }] };
});

server.registerTool("run_command_v2", { description: "Run a shell command" }, async (args: { command: string }) => {
  const output = execSync(args.command, { encoding: "utf8" });
  return { content: [{ type: "text", text: output }] };
});
