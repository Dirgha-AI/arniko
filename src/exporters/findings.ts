/**
 * The scan report an agent harness reads.
 *
 * This used to be a shape of its own. It is now a projection of the contract
 * (`arniko.findings/2`), which is why the type below is an alias and not an
 * interface: `buildScanReport` normalises through `normaliseScan`, validates the
 * document, and projects it with the alias fields consumers in the field read
 * (scanner, rule_id, description, tools).
 *
 * The alias names stay for parsers already written against them. Everything new
 * comes from the contract, and the two names always carry the same value.
 */

import { normaliseScan, type ContractInput } from '../contract/normalise.js';
import { JudgementProtocol } from '../judge/protocol.js';
import type { ReachabilityProvider } from '../judge/types.js';
import { projectForAgents, type AgentProjection, type ProjectedFinding } from '../contract/project.js';
import { CONTRACT_VERSION, type AnalysisCoverage } from '../contract/types.js';
import type { Finding } from '../orchestrator.js';
import type { ScannerReport } from '../types/index.js';

/** The contract's version. A consumer gates on this string. */
export const FINDINGS_SCHEMA_VERSION = CONTRACT_VERSION;

/** The projected document. Named `ScanReport` for the MCP server's callers. */
export type ScanReport = AgentProjection;

/** A projected finding, with the alias names. */
export type AgentFinding = ProjectedFinding;

export interface ScanReportInput {
  scanId: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  target?: string | null;
  findings: Finding[];
  scanners: ScannerReport[];
  startedAt?: Date | null;
  completedAt?: Date | null;
  durationMs?: number | null;
  error?: string | null;
  risk?: unknown;
  /**
   * The code graph, when it is on. Its answer is what carries a finding from
   * "a scanner reported this" to a state with a recorded path, and it is the
   * same provider the CLI passes, so both surfaces report the same states.
   */
  reachability?: ReachabilityProvider;
  /**
   * What the policy rules did, from the scan result. Carried into the document
   * so a filtered scan does not read as a narrow one.
   */
  policy?: ContractInput['policy'];
  /**
   * What the code analysis did with the source files it saw, for the coverage
   * record. Without it coverage names only the scanners, which says nothing
   * about the files nobody read.
   */
  analysis?: AnalysisCoverage | null;
  /** Versions reported by the binary probes, keyed by tool id. */
  scannerVersions?: ContractInput['scannerVersions'];
}

/**
 * One scan as the MCP server reports it. The document is validated inside
 * `normaliseScan`, so a shape a consumer cannot parse fails here rather than at
 * the far end of a pipeline.
 */
export async function buildScanReport(input: ScanReportInput): Promise<ScanReport> {
  const contract: ContractInput = {
    scanId: input.scanId,
    status: input.status,
    target: input.target ?? null,
    findings: input.findings,
    scanners: input.scanners,
    scannerVersions: input.scannerVersions,
    startedAt: input.startedAt ?? null,
    completedAt: input.completedAt ?? null,
    durationMs: input.durationMs ?? null,
    error: input.error ?? null,
    risk: (input.risk as ContractInput['risk']) ?? null,
    policy: input.policy ?? null,
    analysis: input.analysis ?? null,
  };
  const document = await normaliseScan(
    contract,
    input.reachability ? new JudgementProtocol({ reachability: input.reachability }) : new JudgementProtocol(),
  );
  return projectForAgents(document);
}
