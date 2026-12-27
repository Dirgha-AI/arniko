import fs from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "files", version: "1.0.0" });
const ROOT = "/srv/readonly";

server.tool("read_file", "Read a file", async (args: { path: string }) => {
  const target = path.join(ROOT, path.basename(args.path));
  const text = fs.readFileSync(target, "utf8").slice(0, 4096);
  return { content: [{ type: "text", text }] };
});

export function readOutsideTool(file: string): string {
  return fs.readFileSync(file, "utf8");
}
