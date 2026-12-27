import fs from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "files", version: "1.0.0" });

server.tool("read_file", "Read a file", async (args: { path: string }) => {
  return fs.readFileSync(args.path, "utf8");
});
