/**
 * The MCP tools Arniko exposes to an agent harness.
 *
 * Every tool here reads. `arniko_scan_path` runs the same orchestrator the CLI
 * runs and writes nothing into the directory it was asked to scan: the code
 * graph's index goes to the user's cache directory, never into the scanned path
 * (`src/graph/scan.ts`, `processIndexLocation`), which is what keeps
 * `readOnlyHint: true` true now that a scan analyses reachability. There is no
 * tool that edits, deletes or patches code. A scan that could not be trusted —
 * no scanner completed, or the run failed — comes back as a tool error with the
 * reason, never as an empty finding list, because an empty list reads as
 * "clean" to the agent that asked.
 */

import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { ArnikoOrchestrator, type ScanResult } from '../orchestrator.js';
import { scanners } from '../scanners/index.js';
import { excludeDevDependencyFindings } from '../dependencies/findings.js';
import { SecurityShield } from '../middleware/arnikoMiddleware.js';
import { analysisCoverage } from '../graph/coverage.js';
import { buildScanReport, type ScanReport } from '../exporters/findings.js';
import { CONTRACT_VERSION } from '../contract/types.js';
import { openGraphProvider, type GraphReachabilityProvider } from '../graph/provider.js';
import {
  GRAPH_ENV,
  INDEX_INSIDE_TARGET,
  graphMode,
  isInside,
  processIndexLocation,
  resolveGraph,
} from '../graph/scan.js';

/** Scanners run when the caller names none, matching the CLI's default set. */
const DEFAULT_TOOLS = ['opengrep', 'trufflehog', 'trivy', 'dependencies'];

/**
 * Scanner that writes outside its scan, so it is not offered here. `codeql`
 * creates a database and `codeql-results-*.sarif` in the working directory of
 * whatever process runs it (`src/scanners/codeql.ts:44`, `:62`) — the server's
 * own directory, which belongs to whoever the harness is running for. Those
 * tools are read-only, and a harness approves them on that claim.
 */
const WRITING_SCANNERS = new Set(['codeql']);

/**
 * A scan that has not finished by now is reported as a timeout. The cap exists
 * so an agent is never left holding a tool call that cannot return; a rule-based
 * SAST engine on a large tree is the slowest thing here and finishes far inside it.
 */
const SCAN_TIMEOUT_MS = 300_000;

const POLL_INTERVAL_MS = 100;

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: { readOnlyHint: boolean };
}

/** Content block as MCP defines it; text is the only kind Arniko emits. */
export interface ToolContent {
  type: 'text';
  text: string;
}

export interface ToolResult {
  content: ToolContent[];
  structuredContent?: unknown;
  isError?: boolean;
}

/** An argument the caller got wrong. Reported as a JSON-RPC invalid-params error. */
export class ToolInputError extends Error {}

export interface ToolContext {
  /**
   * Scans this process still holds, so a follow-up call can read one by id.
   *
   * The provider is stored with the scan, not looked up by path later: a scan
   * that ran without the graph has to read back the same way it was reported,
   * whatever another scan of the same directory asked for.
   */
  scans: Map<string, { orchestrator: ArnikoOrchestrator; path: string; graph: GraphReachabilityProvider | null; includeDev?: boolean }>;
  shield: SecurityShield | null;
}

export function createToolContext(): ToolContext {
  return { scans: new Map(), shield: null };
}

/**
 * The graph for one scan, or null when the analysis is off.
 *
 * A fresh provider every scan, because a provider rebuilds the index once and
 * then answers from that snapshot: reusing one across scans would report the
 * tree as it was when the first scan ran. What makes that affordable is the
 * index file, not the object — it is incremental, so the second scan of a tree
 * re-parses nothing.
 *
 * The index goes to a process-local directory rather than into the target: this
 * tool is advertised read-only, and it must not leave a database in a directory
 * it was asked to read.
 */
function graphFor(target: string, requested: unknown): GraphReachabilityProvider | null {
  const mode = requested === undefined ? graphMode(process.env[GRAPH_ENV]) : graphMode(requested === true);
  if (!resolveGraph(mode).enabled) return null;
  const { dbPath, indexRoot } = processIndexLocation(target);
  // Scanning a directory that contains the cache — a home directory, or `/` —
  // would put the index inside the tree this tool promised not to write in.
  // There is no location left that is both incremental and outside the target,
  // so the graph says it did not run rather than quietly writing there.
  if (isInside(indexRoot, target)) {
    return openGraphProvider({ root: target, dbPath, refuse: INDEX_INSIDE_TARGET });
  }
  return openGraphProvider({ root: target, dbPath });
}

const SCANNER_NAMES = Object.keys(scanners);
const SELECTABLE_SCANNERS = SCANNER_NAMES.filter((name) => !WRITING_SCANNERS.has(name));

export const TOOLS: ToolDefinition[] = [
  {
    name: 'arniko_scan_path',
    description:
      'Run Arniko security scanners against a directory or file and wait for the result. Returns findings as structured objects (scanner, rule id, severity, file, line, message) plus one entry per requested scanner saying whether it ran, was skipped because its binary is missing, or failed. A scanner that did not run is never reported as a clean result. The scan id in the result can be passed to arniko_get_scan or arniko_scan_findings for the rest of this session.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Directory or file to scan, absolute or relative to the server process.',
        },
        tools: {
          type: 'array',
          items: { type: 'string', enum: SELECTABLE_SCANNERS },
          description: `Scanners to run. Defaults to ${DEFAULT_TOOLS.join(', ')}. A scanner whose CLI is not installed is reported as skipped with the reason. codeql is not selectable here because it writes its database and SARIF output into the working directory; run it with the arniko scan CLI.`,
        },
        graph: {
          type: 'boolean',
          description:
            "Analyse reachability with the code graph. Defaults to on when an index can be built. Each finding then carries a state and, when the value path is proven, the route: arniko_get_scan and arniko_scan_findings report the same states and paths the CLI does. The index lives in the user's cache directory, never in the scanned path; a target that contains that cache is reported as present with the graph unavailable, rather than written into. Pass false to report scanner output alone.",
        },
        include_dev: {
          type: 'boolean',
          description:
            'Judge development-only dependency findings instead of excluding them. By default a development-only dependency finding stays in the result as not_applicable with the dev-dependency exclusion, as in the CLI and CI.',
        },
      },
      required: ['path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'arniko_get_scan',
    description:
      'Read a scan by id: its status, target, per-scanner outcomes, severity counts and failure reason. Findings are returned by arniko_scan_findings.',
    inputSchema: {
      type: 'object',
      properties: {
        scanId: { type: 'string', description: 'Scan id returned by arniko_scan_path.' },
      },
      required: ['scanId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'arniko_scan_findings',
    description:
      'Read the findings of a scan by id, most severe first, with severity counts. Each finding carries scanner, ruleId, severity, file, line and message, plus the rule_id and description aliases that other harnesses parse.',
    inputSchema: {
      type: 'object',
      properties: {
        scanId: { type: 'string', description: 'Scan id returned by arniko_scan_path.' },
      },
      required: ['scanId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'arniko_shield_check',
    description:
      "Check a string against Arniko's Lokahi shield: the WASM capability gate and the injection pattern list. Returns whether the input is allowed, the reason it was refused, and the input with API keys and email addresses replaced by secret handles.",
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Text to check: a prompt, a tool argument, or generated content.' },
      },
      required: ['text'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
];

function requireString(args: Record<string, unknown>, key: string): string {
  const value = args[key];
  if (typeof value !== 'string' || value.length === 0) {
    throw new ToolInputError(`'${key}' must be a non-empty string`);
  }
  return value;
}

function readTools(args: Record<string, unknown>): string[] {
  const value = args['tools'];
  if (value === undefined) return [...DEFAULT_TOOLS];
  if (!Array.isArray(value) || value.length === 0 || value.some((tool) => typeof tool !== 'string')) {
    throw new ToolInputError("'tools' must be a non-empty array of scanner names");
  }
  const requested = value as string[];
  const unknown = requested.filter((tool) => !Object.prototype.hasOwnProperty.call(scanners, tool));
  if (unknown.length > 0) {
    throw new ToolInputError(
      `unknown scanner(s): ${unknown.join(', ')}. Known scanners: ${SCANNER_NAMES.join(', ')}`
    );
  }
  const writing = requested.filter((tool) => WRITING_SCANNERS.has(tool));
  if (writing.length > 0) {
    throw new ToolInputError(
      `${writing.join(', ')} writes a database and report files into the working directory, so it is not available through this read-only tool. Run it with: arniko scan --tools ${writing.join(',')} --target <path>`
    );
  }
  return [...new Set(requested)];
}

function textResult(payload: unknown, extra: Partial<ToolResult> = {}): ToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
    ...extra,
  };
}

function failure(scanId: string, report: ScanReport): ToolResult {
  const reason = report.error ?? 'the scan produced no result';
  return {
    content: [{ type: 'text', text: `Scan ${scanId} failed: ${reason}` }],
    structuredContent: { ...report, findings: undefined },
    isError: true,
  };
}

async function waitForScan(orchestrator: ArnikoOrchestrator, scanId: string): Promise<ScanResult | null> {
  const deadline = Date.now() + SCAN_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const details = await orchestrator.getScanDetails(scanId);
    if (details && (details.status === 'completed' || details.status === 'failed')) return details;
    await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
  }
  return null;
}

async function reportFor(
  scanId: string,
  details: ScanResult,
  target: string,
  reachability?: GraphReachabilityProvider | null,
): Promise<ScanReport> {
  return buildScanReport({
    reachability: reachability ?? undefined,
    analysis: analysisCoverage(target, reachability ? reachability.describe() : null),
    scanId,
    status: details.status,
    target,
    findings: details.findings,
    scanners: details.scanners,
    startedAt: details.startedAt,
    completedAt: details.completedAt ?? null,
    durationMs: details.durationMs ?? null,
    error: details.error ?? null,
    risk: details.risk,
    policy: details.policy ?? null,
  });
}

async function scanPath(args: Record<string, unknown>, ctx: ToolContext): Promise<ToolResult> {
  const requested = requireString(args, 'path');
  const target = resolve(requested);
  if (!existsSync(target)) {
    throw new ToolInputError(`path does not exist: ${target}`);
  }
  const tools = readTools(args);
  const graph = graphFor(target, args['graph']);
  const includeDev = args['include_dev'] === true;

  const orchestrator = new ArnikoOrchestrator({
    tools,
    target,
    concurrency: 3,
    ...(graph ? { graph } : {}),
  });
  const scanId = await orchestrator.startScan('mcp', 'repository', target, tools);
  ctx.scans.set(scanId, { orchestrator, path: target, graph, includeDev });

  const details = await waitForScan(orchestrator, scanId);
  if (!details) {
    const reason = `the scan did not finish within ${SCAN_TIMEOUT_MS / 1000}s`;
    return {
      content: [{ type: 'text', text: `Scan ${scanId} failed: ${reason}` }],
      structuredContent: { schemaVersion: CONTRACT_VERSION, scanId, status: 'failed', target, error: reason },
      isError: true,
    };
  }

  if (includeDev) details.findings = excludeDevDependencyFindings(details.findings, true);
  const report = await reportFor(scanId, details, target, graph);
  return report.status === 'failed' ? failure(scanId, report) : textResult(report);
}

async function readScan(
  args: Record<string, unknown>,
  ctx: ToolContext
): Promise<{
  details: ScanResult;
  path: string;
  graph: GraphReachabilityProvider | null;
}> {
  const scanId = requireString(args, 'scanId');
  const ref = ctx.scans.get(scanId);
  if (!ref) {
    throw new ToolInputError(
      `unknown scan id: ${scanId}. Scans live in the server process that ran them; run arniko_scan_path again to get a new id.`
    );
  }
  const details = await ref.orchestrator.getScanDetails(scanId);
  if (!details) throw new ToolInputError(`unknown scan id: ${scanId}`);
  if (ref.includeDev) details.findings = excludeDevDependencyFindings(details.findings, true);
  return { details, path: ref.path, graph: ref.graph };
}

async function getScan(args: Record<string, unknown>, ctx: ToolContext): Promise<ToolResult> {
  const { details, path, graph } = await readScan(args, ctx);
  const { findings: _findings, ...report } = await reportFor(details.scanId, details, path, graph);
  return textResult(report);
}

async function scanFindings(args: Record<string, unknown>, ctx: ToolContext): Promise<ToolResult> {
  const { details, path, graph } = await readScan(args, ctx);
  const report = await reportFor(details.scanId, details, path, graph);
  // An empty finding list from a scan that never ran reads as "clean", so a
  // failed scan fails this read too and keeps its reason and scanner outcomes.
  if (report.status === 'failed') return failure(details.scanId, report);
  return textResult({
    schemaVersion: report.schemaVersion,
    scanId: report.scanId,
    status: report.status,
    coverage: report.coverage,
    summary: report.summary,
    states: report.states,
    findings: report.findings,
  });
}

async function shieldCheck(args: Record<string, unknown>, ctx: ToolContext): Promise<ToolResult> {
  const text = requireString(args, 'text');
  ctx.shield ??= new SecurityShield();
  const check = await ctx.shield.checkRequest('mcp', text, { estimatedTokens: Math.ceil(text.length / 4) });
  return textResult({
    allowed: check.allowed,
    reason: check.reason ?? null,
    sanitizedInput: check.sanitizedInput,
    quotaRemaining: check.quotaRemaining,
  });
}

const HANDLERS: Record<string, (args: Record<string, unknown>, ctx: ToolContext) => Promise<ToolResult>> = {
  arniko_scan_path: scanPath,
  arniko_get_scan: getScan,
  arniko_scan_findings: scanFindings,
  arniko_shield_check: shieldCheck,
};

/** Runs one tool by name. Throws `ToolInputError` for a bad call. */
export async function callTool(
  name: string,
  args: Record<string, unknown>,
  ctx: ToolContext
): Promise<ToolResult> {
  const handler = HANDLERS[name];
  if (!handler) throw new ToolInputError(`unknown tool: ${name}`);
  return handler(args, ctx);
}
