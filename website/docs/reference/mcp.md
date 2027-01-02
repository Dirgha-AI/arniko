---
title: MCP server
sidebar_position: 6
---

# MCP server

`arniko mcp` serves the scanner over the Model Context Protocol on stdin and
stdout. An agent harness calls Arniko as a tool instead of shelling out and
parsing terminal output.

Protocol messages are the only thing written to stdout. Every log line and
progress message goes to stderr, so the stream stays parseable.

## Four tools, all read-only

| Tool | Input | Returns |
|---|---|---|
| `arniko_scan_path` | `path`, optional `tools`, optional `graph` | The scan report: status, one entry per requested scanner, severity counts, findings |
| `arniko_get_scan` | `scanId` | The same report without the findings |
| `arniko_scan_findings` | `scanId` | Findings, most severe first, plus the counts |
| `arniko_shield_check` | `text` | Whether the input gate allows the string, the reason if not, and the input with credentials replaced by handles |

A scan that could not be trusted comes back as a tool error carrying the reason:
no scanner completed, or the run failed. It is never an empty finding list. A
scanner whose binary is not installed is reported `skipped` with the reason, so
its silence cannot be read as a clean result.

Scan ids live for the life of the server process. The server starts when the
harness starts, and the scans it ran stay in its memory.

## Two deliberate gaps

There is no SBOM tool. A tool that answered with an empty component list would
read as "supply chain is clean". The SBOM generator needs a pnpm lockfile that the
server does not go looking for.

`codeql` is not selectable. It writes its database and its results file into the
working directory of the process that runs it, which a read-only tool must not
do. Run it with `arniko scan --tools codeql --target <path>`.

## Finding shape

Each finding carries `scanner`, `ruleId`, `severity`, `title`, `file`, `line`
and `message`, plus the `tool`, `rule_id` and `description` aliases other
harnesses parse. All names carry the same value, so a parser written for either
one works.

```json
{
  "scanner": "opengrep",
  "tool": "opengrep",
  "ruleId": "demo.command-injection",
  "rule_id": "demo.command-injection",
  "severity": "high",
  "title": "demo.command-injection",
  "file": "/repo/src/app.ts",
  "line": 8,
  "message": "A request value reaches a shell command.",
  "description": "A request value reaches a shell command."
}
```

## Connecting a harness

One command runs the server from npm, with no checkout:

```bash
npx -y @dirgha/arniko mcp
```

Every host entry below is that command. Claude Desktop and Cursor read `mcpServers`, VS Code reads `servers`, OpenCode reads `mcp`, and Hermes reads `mcp_servers` in its YAML config.

```json title="claude_desktop_config.json, or ~/.cursor/mcp.json"
{
  "mcpServers": {
    "arniko": {
      "command": "npx",
      "args": ["-y", "@dirgha/arniko", "mcp"]
    }
  }
}
```

```json title=".vscode/mcp.json"
{
  "servers": {
    "arniko": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@dirgha/arniko", "mcp"]
    }
  }
}
```

```json title="opencode.json"
{
  "mcp": {
    "arniko": {
      "type": "local",
      "command": ["npx", "-y", "@dirgha/arniko", "mcp"]
    }
  }
}
```

```yaml title="Hermes ~/.hermes/config.yaml"
mcp_servers:
  arniko:
    command: npx
    args: ["-y", "@dirgha/arniko", "mcp"]
```

From a checkout, build first and point the command at the build.

```json title="~/.dirgha/mcp.json"
{
  "arniko": {
    "type": "stdio",
    "command": "node",
    "args": ["/path/to/arniko/dist/cli.js", "mcp"]
  }
}
```

## Index location

The MCP tools are advertised read-only. They index into the user's own cache,
never into the tree they were asked to read:

```text
$XDG_CACHE_HOME/arniko/graph/<target key>      ~/.cache/… when unset
```

The cache rather than the system temp directory, because a world-writable,
predictable path can be created by another local user first. `ARNIKO_GRAPH_INDEX`
still wins, so a caller that wants one index for both surfaces can name it.

One edge case is reported rather than papered over. A target that contains the
cache — a scan of a home directory, or of `/` — has no location that is both
incremental and outside the tree. The analysis reports
`mcp_index_inside_target` and the findings stay `present`.
