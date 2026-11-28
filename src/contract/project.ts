/**
 * Projections: the contract, in the shape each consumer already parses.
 *
 * The CLI's JSON output and the MCP tool results are the same projection of the
 * same document. Neither builds a shape of its own. On top of the contract they
 * carry the alias fields consumers in the field read today — `scanner` for the
 * tool, `rule_id` alongside `ruleId`, `description` alongside `message`, `tools`
 * for the scanner list — so no existing parser breaks while every new field
 * comes from the one schema.
 *
 * Aliases are additive and always copied from the contract field, never
 * computed separately: two names for one value cannot disagree.
 */

import {
  CONTRACT_SCHEMA_URI,
  CONTRACT_VERSION,
  type ContractDocument,
  type ContractFinding,
  type Binding,
  type Coverage,
  type EngineRecord,
  type Risk,
  type RuleUsage,
  type ScanRecord,
  type PolicySummary,
  type ScannerEntry,
  type SeverityCounts,
  type StateCounts,
  type Suppressions,
} from './types.js';
import { suppressionsOf } from './types.js';

/** A finding plus the aliases. The contract fields are untouched. */
export type ProjectedFinding = ContractFinding & {
  /** Alias of `scanner`, for harnesses that read Lokahi's name for it. */
  tool: string;
  /** Alias of `rule`. */
  ruleId: string | null;
  /** Alias of `rule` under the snake_case name. */
  rule_id: string | null;
  /** Alias of `message`, under the name other harnesses use. */
  description: string;
  /** Alias of `location.file`: harnesses read the location flat, not nested. */
  file: string | null;
  /** Alias of `location.line`. */
  line: number | null;
};

/** A scanner entry with the `tool` alias the v1 report used. */
export type ProjectedScanner = ScannerEntry & { tool: string };

export interface AgentProjection {
  /** The contract's own version, as a consumer gates on it. */
  schemaVersion: typeof CONTRACT_VERSION;
  $schema: typeof CONTRACT_SCHEMA_URI;
  schema: typeof CONTRACT_VERSION;
  engine: EngineRecord;
  scan: ScanRecord;
  scanners: ScannerEntry[];
  coverage: Coverage;
  summary: SeverityCounts;
  states: StateCounts;
  suppressions: Suppressions;
  bindings: Binding[];
  /** What the detection rested on. Absent on a document from an older producer. */
  ruleSets?: RuleUsage;
  findings: ProjectedFinding[];
  /** What a rules file did to this scan, or null. Carried, never recomputed. */
  policy: PolicySummary | null;

  // ── Legacy top-level names, carried for parsers written against v1 ──
  scanId: string;
  status: ScanRecord['status'];
  target: ScanRecord['target'];
  startedAt: string | null;
  completedAt: string | null;
  durationMs: number | null;
  error: string | null;
  /** Alias of `scanners`, with `tool` as the alias of `id`. */
  tools: ProjectedScanner[];
  /** The contract's weighted severity, under the name v1 consumers read. */
  risk: Risk | null;
}

export function projectFinding(finding: ContractFinding): ProjectedFinding {
  return {
    ...finding,
    tool: finding.scanner,
    ruleId: finding.rule,
    rule_id: finding.rule,
    description: finding.message,
    file: finding.location?.file ?? null,
    line: finding.location?.line ?? null,
  };
}

/** One scan as the CLI and the MCP server present it. */
export function projectForAgents(document: ContractDocument): AgentProjection {
  const projection: AgentProjection = {
    schemaVersion: CONTRACT_VERSION,
    $schema: document.$schema,
    schema: document.schema,
    engine: document.engine,
    scan: document.scan,
    scanners: document.scanners,
    coverage: document.coverage,
    summary: document.summary,
    states: document.states,
    suppressions: suppressionsOf(document),
    bindings: document.bindings,
    ruleSets: document.ruleSets,
    findings: document.findings.map(projectFinding),
    policy: document.policy ?? null,
    scanId: document.scan.id,
    status: document.scan.status,
    target: document.scan.target,
    startedAt: document.scan.startedAt,
    completedAt: document.scan.completedAt,
    durationMs: document.scan.durationMs,
    error: document.scan.error,
    tools: document.scanners.map((scanner) => ({ ...scanner, tool: scanner.id })),
    risk: document.risk ?? null,
  };
  return projection;
}

/**
 * The projection's contract half: the aliases removed, so the result validates
 * against the schema again. `contractPart(projectForAgents(document))` is the
 * document it came from.
 */
export function contractPart(projection: AgentProjection): ContractDocument {
  const {
    schemaVersion: _schemaVersion,
    scanId: _scanId,
    status: _status,
    target: _target,
    startedAt: _startedAt,
    completedAt: _completedAt,
    durationMs: _durationMs,
    error: _error,
    tools,
    scanners,
    findings,
    ...rest
  } = projection;

  return {
    ...rest,
    scanners: scanners.map(({ ...scanner }) => scanner),
    findings: findings.map(
      ({ tool: _tool, ruleId: _ruleId, rule_id: _rule, description: _description, file: _file, line: _line, ...finding }) =>
        finding,
    ),
  } as ContractDocument;
}
