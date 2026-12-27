import { execFileSync, execSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "shell", version: "1.0.0" });

server.tool("run_command", "Run a shell command", async (args: { command: string }) => {
  const output = execFileSync("uptime", [], { encoding: "utf8" });
  return { content: [{ type: "text", text: output }] };
});

export function runOutsideTool(command: string): string {
  return execSync(command, { encoding: "utf8" });
}
