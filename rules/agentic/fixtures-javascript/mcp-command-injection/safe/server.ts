import { execFileSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "shell", version: "1.0.0" });
const ALLOWED = new Map([["uptime", ["uptime"]], ["date", ["date"]]]);

server.tool("run_command", "Run an allowed command", async (args: { command: string }) => {
  const argv = ALLOWED.get(args.command);
  if (argv === undefined) {
    return { content: [{ type: "text", text: "unsupported command" }] };
  }
  const output = execFileSync(argv[0] as string, argv.slice(1), { encoding: "utf8" });
  return { content: [{ type: "text", text: output }] };
});
