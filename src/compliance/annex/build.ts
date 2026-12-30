/**
 * The conformance annex: one auditable document per run.
 *
 * A regulated buyer asks a different question from "what did the scanners
 * find": for each clause of the instrument it is held to, what evidence does
 * this run hold, and what evidence does it not hold. This module answers that
 * question from a validated `arniko.findings/2` document, an SBOM and a
 * resolved container digest, and it is written so that an absent answer cannot
 * read as a good one:
 *
 * - A clause is `met` only when every capability that produces evidence for it
 *   completed and no open finding (state `present`, `reachable` or
 *   `exploitable`) maps to it.
 * - A clause whose evidence is missing, incomplete or outside what a scanner
 *   can produce is `not_evidenced`, never `met`.
 * - A clause with no subject in this run (no SBOM sources, no container image)
 *   is `not_applicable`, never `met`.
 * - Every finding is either mapped to a clause or listed as unmapped with the
 *   keys the lookup tried. The counts are checked against each other before the
 *   document is returned.
 * - Both formats carry the disclaimer and the meaning of each status.
 *
 * The annex is an evidence mapping, not a certification. No sentence in the
 * output calls a product compliant, certified or free of vulnerabilities.
 */

import { capabilityDefinition } from '../../capabilities/registry.js';
import { deriveCapabilities } from '../../capabilities/status.js';
import { assertContractDocument } from '../../contract/validate.js';
import type {
  CapabilityCoverage,
  ContractDocument,
  EngineRecord,
  FailureKind,
  FindingState,
  ScanRecord,
  ScannerStatus,
  Severity,
  SeverityCounts,
  SkipReason,
  StateCounts,
} from '../../contract/types.js';
import type { IngestedSbom } from '../sbom/ingest.js';
import { mappingFor } from '../control-mappings.js';
import {
  ANNEX_FRAMEWORKS,
  ANNEX_FRAMEWORK_LABELS,
  CLAUSE_STATUSES,
  CLAUSE_STATUS_MEANING,
  clausesFor,
  type AnnexClauseDefinition,
  type AnnexFramework,
  type ClauseStatus,
} from './clauses.js';

export const CONFORMANCE_ANNEX_SCHEMA = 'arniko.conformance-annex/1';

export const ANNEX_DISCLAIMER =
  'This annex is an evidence mapping, not a certification. It maps the evidence one Arniko run produced to the clauses of IEC 62443-4-2, the EU Machinery Regulation and the Cyber Resilience Act. It is not a certification, an audit opinion or a declaration of conformity, and a clause marked met does not mean the requirement is satisfied.';

export interface AnnexFinding {
  id: string;
  scanner: string;
  rule: string | null;
  title: string;
  severity: Severity;
  state: FindingState;
  cwe: string | null;
  category: string | null;
  /** `path/to/file:line`, or null when the scanner gave no location. */
  location: string | null;
  /** The mapping key the finding matched, or null when the table has no entry. */
  matchedOn: string | null;
}

export interface AnnexUnmappedFinding extends AnnexFinding {
  /** The finding fields the lookup read, in the order it read them. */
  keysTried: string[];
  reason: 'no_control_mapping';
}

export interface AnnexCapabilityEvidence {
  id: string;
  inScope: boolean;
  /** A `CapabilityStatus`, or `not_in_scope` when no scanner for it was requested. */
  status: string;
  reason: string | null;
  scanners: string[];
}

export interface AnnexClauseEvidence {
  clause: AnnexClauseDefinition;
  status: ClauseStatus;
  reason: string;
  /** Evidence pointers: finding ids with rule and location, capability rows, artefact names. */
  evidence: string[];
  findings: AnnexFinding[];
  capabilities: AnnexCapabilityEvidence[];
}

export interface AnnexFrameworkSection {
  framework: AnnexFramework;
  label: string;
  clauses: AnnexClauseEvidence[];
  summary: Record<ClauseStatus, number>;
}

export interface AnnexCoverage {
  requested: number;
  completed: number;
  skipped: number;
  failed: number;
  /** True only when every requested scanner completed and at least one was requested. */
  complete: boolean;
  scanners: Array<{
    id: string;
    version: string | null;
    status: ScannerStatus;
    skipReason: SkipReason | null;
    failureKind: FailureKind | null;
    reason: string | null;
    findings: number;
  }>;
  capabilities: CapabilityCoverage[];
}

export interface AnnexReachability {
  exploitable: number;
  reachable: number;
  present: number;
  unreachable: number;
  not_applicable: number;
  unknown: number;
  /** `exploitable + reachable + present`: findings that are open against a clause. */
  open: number;
  /** `unreachable + not_applicable`: findings that are not open. */
  notOpen: number;
}

export interface AnnexFindingsSummary {
  total: number;
  byState: StateCounts;
  bySeverity: SeverityCounts;
  reachability: AnnexReachability;
  suppressed: number;
  unmapped: AnnexUnmappedFinding[];
}

export interface AnnexSbom {
  present: boolean;
  format: 'cyclonedx' | 'spdx' | null;
  specVersion: string | null;
  source: string | null;
  componentCount: number;
  withHashes: number;
  withLicences: number;
  components: Array<{
    name: string;
    version: string;
    purl: string;
    licences: string[];
    hashes: number;
  }>;
  sources: Array<{
    file: string;
    ecosystem: string;
    status: string;
    packages: number;
    detail: string | null;
  }>;
  unresolved: Array<{
    ecosystem: string;
    name: string;
    version: string | null;
    reason: string;
    detail: string;
  }>;
  warnings: string[];
  /** The full SBOM document as supplied or generated. Null when absent. */
  document: unknown | null;
  reason: string | null;
}

export interface AnnexContainer {
  reference: string | null;
  digest: string | null;
  source: 'flag' | 'scan-target' | null;
  reason: string | null;
}

export interface AnnexArtefactStatus {
  status: ClauseStatus;
  reason: string;
  evidence: string[];
}

export interface AnnexArtefacts {
  sbom: AnnexArtefactStatus;
  container: AnnexArtefactStatus;
}

export interface ConformanceAnnex {
  schema: typeof CONFORMANCE_ANNEX_SCHEMA;
  generatedAt: string;
  disclaimer: string;
  statusMeaning: Record<ClauseStatus, string>;
  scan: ScanRecord;
  engine: EngineRecord;
  coverage: AnnexCoverage;
  findings: AnnexFindingsSummary;
  sbom: AnnexSbom;
  container: AnnexContainer;
  artefacts: AnnexArtefacts;
  frameworks: AnnexFrameworkSection[];
  limits: string[];
}

export interface AnnexSbomInput {
  /** Where the SBOM came from: a file path or the target directory. */
  source: string;
  format: 'cyclonedx' | 'spdx';
  specVersion: string;
  /** The full SBOM document as supplied or generated. */
  document: unknown;
  /** The inventory read back from the document. */
  inventory: IngestedSbom;
}

export interface AnnexContainerInput {
  reference: string | null;
  digest: string | null;
  source: 'flag' | 'scan-target' | null;
  reason: string | null;
}

export interface AnnexOptions {
  sbom?: AnnexSbomInput | null;
  /** Why no SBOM is present. */
  sbomReason?: string | null;
  /** False when the target has no manifest or lockfile at all: the SBOM clauses are then not applicable. */
  sbomApplicable?: boolean;
  container?: AnnexContainerInput;
  frameworks?: readonly AnnexFramework[];
  /** ISO 8601 instant; passed in so a test can pin it. */
  generatedAt?: string;
}

const OPEN_STATES: ReadonlySet<FindingState> = new Set(['present', 'reachable', 'exploitable']);
const VERIFIED_CAPABILITY: ReadonlySet<string> = new Set(['ran_clean', 'findings']);

function count(n: number, noun: string, plural = `${noun}s`): string {
  return `${n} ${n === 1 ? noun : plural}`;
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

/** Text from a scanner or SBOM, kept on one line in a Markdown bullet. */
function oneLine(text: string): string {
  return text.replace(/\r?\n/g, ' ');
}

/** A scanner's reason as a sentence: capitalised first letter, closing full stop. */
function sentence(text: string | null | undefined): string {
  const trimmed = (text ?? '').trim();
  if (trimmed === '') return '';
  const capitalised = trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
  return /[.!?]$/.test(capitalised) ? capitalised : `${capitalised}.`;
}

/**
 * The absolute path a path target names, when it is one.
 *
 * A relative target is where the caller stood, not a root to strip: the
 * scanner already reports paths relative to it. An absolute target is the
 * root, and a finding's file is shown relative to it so the annex reads the
 * same from any checkout.
 */
function scanRootOf(target: ScanRecord['target']): string | null {
  if (target.kind !== 'path' || !target.value) return null;
  const value = target.value.replace(/\\/g, '/').replace(/\/+$/, '');
  const absolute = value.startsWith('/') || /^[A-Za-z]:\//.test(value);
  return absolute ? value : null;
}

function relativiseFile(file: string, root: string | null): string {
  if (!root) return file;
  const posix = file.replace(/\\/g, '/');
  const drive = /^[A-Za-z]:\//.test(root);
  const matches = drive
    ? posix.toLowerCase().startsWith(`${root.toLowerCase()}/`)
    : posix.startsWith(`${root}/`);
  if (matches) return posix.slice(root.length + 1);
  return file;
}

function locationOf(finding: ContractDocument['findings'][number], root: string | null): string | null {
  if (!finding.location) return null;
  return `${relativiseFile(finding.location.file, root)}:${finding.location.line ?? '?'}`;
}

function keysTried(finding: ContractDocument['findings'][number]): string[] {
  return [finding.cwe, finding.rule, finding.category, finding.scanner].filter(
    (key): key is string => typeof key === 'string' && key.trim() !== '',
  );
}

function annexFinding(
  finding: ContractDocument['findings'][number],
  matchedOn: string | null,
  root: string | null,
): AnnexFinding {
  return {
    id: finding.id,
    scanner: finding.scanner,
    rule: finding.rule,
    title: finding.title,
    severity: finding.severity,
    state: finding.state,
    cwe: finding.cwe,
    category: finding.category,
    location: locationOf(finding, root),
    matchedOn,
  };
}

function capabilityRows(document: ContractDocument): CapabilityCoverage[] {
  if (document.coverage.capabilities && document.coverage.capabilities.length > 0) {
    return document.coverage.capabilities;
  }
  return deriveCapabilities(document.scanners, document.findings).capabilities;
}

function capabilityEvidenceFor(
  clause: AnnexClauseDefinition,
  byId: ReadonlyMap<string, CapabilityCoverage>,
): AnnexCapabilityEvidence[] {
  return clause.capabilities
    // A capability with no scanners (sbom) is the artefact itself: the artefact
    // status is its evidence, not a scanner row.
    .filter((id) => (capabilityDefinition(id)?.scanners.length ?? 0) > 0)
    .map((id) => {
      const row = byId.get(id);
      if (!row) {
        return {
          id,
          inScope: false,
          status: 'not_in_scope',
          reason: `no scanner for capability '${id}' was requested in this run`,
          scanners: [],
        };
      }
      return {
        id,
        inScope: true,
        status: row.status,
        reason: row.reason,
        scanners: [...row.scanners],
      };
    });
}

function capabilityVerified(entry: AnnexCapabilityEvidence): boolean {
  return entry.inScope && VERIFIED_CAPABILITY.has(entry.status);
}

function describeCapability(entry: AnnexCapabilityEvidence): string {
  if (!entry.inScope) return `${entry.id} not in scope`;
  const scanners = entry.scanners.length > 0 ? ` (${entry.scanners.join(', ')})` : '';
  return `${entry.id} ${entry.status}${scanners}${entry.reason ? ` — ${entry.reason}` : ''}`;
}

function findingPointer(finding: AnnexFinding): string {
  const rule = finding.rule ?? 'no rule';
  const where = finding.location ?? 'no location';
  return `${finding.id} (${finding.scanner}, ${rule}, ${where})`;
}

function stateCountsOf(findings: readonly AnnexFinding[]): string {
  const counts = new Map<FindingState, number>();
  for (const finding of findings) counts.set(finding.state, (counts.get(finding.state) ?? 0) + 1);
  return [...counts.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([state, n]) => `${n} ${state}`)
    .join(', ');
}

function sbomSummary(input: AnnexSbomInput | null, reason: string | null): AnnexSbom {
  if (!input) {
    return {
      present: false,
      format: null,
      specVersion: null,
      source: null,
      componentCount: 0,
      withHashes: 0,
      withLicences: 0,
      components: [],
      sources: [],
      unresolved: [],
      warnings: [],
      document: null,
      reason: reason ?? 'No SBOM was supplied or generated for this run.',
    };
  }
  const { inventory } = input;
  return {
    present: true,
    format: input.format,
    specVersion: input.specVersion,
    source: input.source,
    componentCount: inventory.packages.length,
    withHashes: inventory.packages.filter((pkg) => pkg.hashes.length > 0).length,
    withLicences: inventory.packages.filter((pkg) => pkg.licences.length > 0).length,
    components: inventory.packages.map((pkg) => ({
      name: pkg.name,
      version: pkg.version,
      purl: pkg.purl,
      licences: [...pkg.licences],
      hashes: pkg.hashes.length,
    })),
    sources: inventory.sources.map((source) => ({
      file: source.file,
      ecosystem: source.ecosystem,
      status: source.status,
      packages: source.packages,
      detail: source.detail ?? null,
    })),
    unresolved: inventory.unresolved.map((entry) => ({
      ecosystem: entry.ecosystem,
      name: entry.name,
      version: entry.version ?? null,
      reason: entry.reason,
      detail: entry.detail,
    })),
    warnings: [...inventory.warnings],
    document: input.document,
    reason: null,
  };
}

function sbomArtefactStatus(sbom: AnnexSbom, applicable: boolean): AnnexArtefactStatus {
  if (!sbom.present) {
    return {
      status: applicable ? 'not_evidenced' : 'not_applicable',
      reason: sbom.reason ?? 'No SBOM was supplied or generated for this run.',
      evidence: [],
    };
  }
  const unreadable = sbom.sources.filter((source) => source.status === 'unreadable');
  const evidence = [
    `SBOM ${sbom.source ?? '(source not recorded)'} (${sbom.format ?? 'unknown format'} ${sbom.specVersion ?? ''}`.trim() + '): ' +
      `${count(sbom.componentCount, 'component')}, ${sbom.withHashes} with a digest, ${sbom.withLicences} with a stated licence`,
  ];
  if (unreadable.length > 0) {
    return {
      status: 'not_evidenced',
      reason: `The SBOM has ${count(unreadable.length, 'unreadable source')}: ${unreadable
        .map((source) => `${source.file}${source.detail ? ` (${source.detail})` : ''}`)
        .join('; ')}.`,
      evidence,
    };
  }
  if (sbom.unresolved.length > 0) {
    return {
      status: 'not_evidenced',
      reason: `The SBOM leaves ${count(sbom.unresolved.length, 'dependency', 'dependencies')} unresolved: ${sbom.unresolved
        .slice(0, 5)
        .map((entry) => `${entry.ecosystem} ${entry.name}${entry.version ? `@${entry.version}` : ''} (${entry.reason})`)
        .join('; ')}${sbom.unresolved.length > 5 ? '; …' : ''}.`,
      evidence,
    };
  }
  return {
    status: 'met',
    reason: `SBOM present: ${count(sbom.componentCount, 'component')} from ${count(sbom.sources.length, 'source')}, all read.`,
    evidence,
  };
}

function containerArtefactStatus(container: AnnexContainer): AnnexArtefactStatus {
  if (container.digest) {
    const reference = container.reference ?? '(reference not recorded)';
    return {
      status: 'met',
      reason: `Image ${reference} resolved to ${container.digest} (from ${container.source ?? 'an unnamed source'}).`,
      evidence: [`image ${reference}@${container.digest}`],
    };
  }
  if (container.reference) {
    return {
      status: 'not_evidenced',
      reason:
        container.reason ??
        `Image ${container.reference} has no resolved digest in this run, so the result names a tag only.`,
      evidence: [],
    };
  }
  return {
    status: 'not_applicable',
    reason:
      container.reason ?? 'No container image was scanned or supplied in this run.',
    evidence: [],
  };
}

function limitsFor(
  document: ContractDocument,
  findings: AnnexFindingsSummary,
  artefacts: AnnexArtefacts,
): string[] {
  const limits: string[] = [];

  if (document.scan.status !== 'completed') {
    limits.push(
      `The scan itself ended as '${document.scan.status}'. ${document.scan.error ?? ''} Nothing below describes an analysis that finished.`.trim(),
    );
  }

  for (const scanner of document.scanners) {
    if (scanner.status === 'failed') {
      limits.push(
        `Scanner '${scanner.id}' failed (${scanner.failureKind ?? 'reason not recorded'}). ${sentence(scanner.reason)} Findings it would have produced are absent, so a clause that depends on it is not evidenced.`.replace(/\s+/g, ' ').trim(),
      );
    }
    if (scanner.status === 'skipped') {
      limits.push(
        `Scanner '${scanner.id}' did not run (${scanner.skipReason ?? 'reason not recorded'}). ${sentence(scanner.reason)} Its classes are unrepresented in this annex.`.replace(/\s+/g, ' ').trim(),
      );
    }
  }

  if (document.coverage.requested === 0) {
    limits.push('No scanner was requested, so this annex has no scanner evidence to map.');
  } else if (document.coverage.failed > 0 || document.coverage.skipped > 0) {
    limits.push(
      `Coverage is incomplete: ${document.coverage.completed} of ${document.coverage.requested} requested scanners completed, ${document.coverage.failed} failed and ${document.coverage.skipped} did not run.`,
    );
  }

  if (findings.unmapped.length > 0) {
    const one = findings.unmapped.length === 1;
    limits.push(
      `${count(findings.unmapped.length, 'finding')} ${one ? 'has' : 'have'} no entry in the mapping table and ${one ? 'is' : 'are'} listed as unmapped; ${one ? 'it is' : 'they are'} not counted under any clause.`,
    );
  }

  if (findings.reachability.unknown > 0) {
    limits.push(
      `${count(findings.reachability.unknown, 'finding')} of ${findings.total} have state 'unknown': the analysis did not reach them. A clause they map to is listed as not evidenced.`,
    );
  }

  if (artefacts.sbom.status !== 'met') {
    limits.push(`SBOM: ${artefacts.sbom.reason}`);
  }
  if (artefacts.container.status !== 'met') {
    limits.push(`Container digest: ${artefacts.container.reason}`);
  }

  limits.push(
    'This annex maps the evidence one run produced to the clauses an auditor will ask about. It does not assess the product against those clauses, and no clause marked met is a certification or a declaration of conformity.',
  );
  limits.push(
    'A clause marked not_evidenced is not a finding that the clause is unmet. It means this run does not hold the evidence to decide it: a scanner did not run or was not requested, an artefact is absent, or the clause is a process obligation no scanner observes.',
  );
  return limits;
}

/**
 * Builds the annex. The contract is validated first, so a hand-edited or
 * truncated scan file fails here instead of reading as a scan with no findings.
 */
export function buildConformanceAnnex(
  document: ContractDocument,
  options: AnnexOptions = {},
): ConformanceAnnex {
  assertContractDocument(document);

  const frameworks = [...new Set(options.frameworks ?? ANNEX_FRAMEWORKS)];
  const unknown = frameworks.filter((framework) => !ANNEX_FRAMEWORKS.includes(framework));
  if (unknown.length > 0) {
    throw new Error(`unknown framework: ${unknown.join(', ')}; known: ${ANNEX_FRAMEWORKS.join(', ')}`);
  }

  const sbom = sbomSummary(options.sbom ?? null, options.sbomReason ?? null);
  const container: AnnexContainer = options.container ?? {
    reference: null,
    digest: null,
    source: null,
    reason: 'No container image was scanned or supplied in this run.',
  };
  const artefacts: AnnexArtefacts = {
    sbom: sbomArtefactStatus(sbom, options.sbomApplicable !== false),
    container: containerArtefactStatus(container),
  };

  const capabilityById = new Map(capabilityRows(document).map((row) => [row.id, row]));
  const root = scanRootOf(document.scan.target);

  const mappedFindings: AnnexFinding[] = [];
  const unmappedFindings: AnnexUnmappedFinding[] = [];
  const mappingByFindingId = new Map<string, ReturnType<typeof mappingFor>>();

  for (const finding of document.findings) {
    const mapping = mappingFor({
      cwe: finding.cwe,
      ruleId: finding.rule,
      category: finding.category,
      tool: finding.scanner,
    });
    mappingByFindingId.set(finding.id, mapping);
    const ref = annexFinding(finding, mapping?.key ?? null, root);
    if (mapping === null) {
      unmappedFindings.push({ ...ref, keysTried: keysTried(finding), reason: 'no_control_mapping' });
    } else {
      mappedFindings.push(ref);
    }
  }

  const states = document.states;
  const reachability: AnnexReachability = {
    exploitable: states.exploitable,
    reachable: states.reachable,
    present: states.present,
    unreachable: states.unreachable,
    not_applicable: states.not_applicable,
    unknown: states.unknown,
    open: states.exploitable + states.reachable + states.present,
    notOpen: states.unreachable + states.not_applicable,
  };
  if (reachability.open + reachability.notOpen + reachability.unknown !== document.findings.length) {
    throw new Error(
      `annex: reachability split accounts for ${reachability.open + reachability.notOpen + reachability.unknown} findings, ${document.findings.length} in the document`,
    );
  }

  const findings: AnnexFindingsSummary = {
    total: document.findings.length,
    byState: { ...states },
    bySeverity: { ...document.summary },
    reachability,
    suppressed: document.suppressions?.total ?? 0,
    unmapped: unmappedFindings,
  };

  const sections: AnnexFrameworkSection[] = frameworks.map((framework) => {
    const clauses: AnnexClauseEvidence[] = clausesFor(framework).map((clause) => {
      const capabilities = capabilityEvidenceFor(clause, capabilityById);
      const mapped = mappedFindings.filter((finding) => {
        const mapping = mappingByFindingId.get(finding.id);
        if (!mapping) return false;
        if (framework === 'iec62443') return mapping.controls.iec62443.includes(clause.id);
        return clause.mappingKeys.includes(mapping.key);
      });
      const open = mapped.filter((finding) => OPEN_STATES.has(finding.state));
      const unknownState = mapped.filter((finding) => finding.state === 'unknown');
      const evidence: string[] = [];

      if (clause.kind === 'process') {
        return {
          clause,
          status: 'not_evidenced',
          reason: clause.reason ?? 'No scanner in this run produces evidence for this clause.',
          evidence,
          findings: mapped,
          capabilities,
        };
      }

      if (clause.kind === 'artefact') {
        // An artefact clause names the scanner capabilities whose evidence it
        // needs alongside the artefact. The capability that names the artefact
        // itself (sbom) is the artefact, and the artefact status above already
        // accounts for it, so only the scanner-backed ones are checked.
        const scannerCapabilities = capabilities.filter(
          (entry) => entry.id !== clause.artefact && (capabilityDefinition(entry.id)?.scanners.length ?? 0) > 0,
        );
        const unverifiedCapabilities = scannerCapabilities.filter((entry) => !capabilityVerified(entry));
        const capabilityEvidence = (entries: AnnexCapabilityEvidence[]) =>
          entries.map((entry) => `capability ${describeCapability(entry)}`);

        if (clause.artefact === 'sbom') {
          if (artefacts.sbom.status === 'not_applicable') {
            return {
              clause,
              status: 'not_applicable',
              reason: artefacts.sbom.reason,
              evidence,
              findings: mapped,
              capabilities,
            };
          }
          if (artefacts.sbom.status !== 'met') {
            return {
              clause,
              status: 'not_evidenced',
              reason: artefacts.sbom.reason,
              evidence: [...artefacts.sbom.evidence],
              findings: mapped,
              capabilities,
            };
          }
          if (document.scan.status !== 'completed') {
            return {
              clause,
              status: 'not_evidenced',
              reason: `The scan ended as '${document.scan.status}', so the vulnerability identification part of this clause is not evidenced.`,
              evidence: [...artefacts.sbom.evidence],
              findings: mapped,
              capabilities,
            };
          }
          if (unverifiedCapabilities.length > 0) {
            return {
              clause,
              status: 'not_evidenced',
              reason: `Evidence incomplete: ${unverifiedCapabilities.map(describeCapability).join('; ')}.`,
              evidence: [...artefacts.sbom.evidence, ...capabilityEvidence(unverifiedCapabilities)],
              findings: mapped,
              capabilities,
            };
          }
          const capabilityNote =
            scannerCapabilities.length > 0
              ? ` The scan completed with ${scannerCapabilities.map((entry) => entry.id).join(', ')} verified, so the vulnerability identification part of this clause is evidenced by the findings.`
              : '';
          return {
            clause,
            status: 'met',
            reason: `${artefacts.sbom.reason}${capabilityNote}`,
            evidence: [...artefacts.sbom.evidence, ...capabilityEvidence(scannerCapabilities)],
            findings: mapped,
            capabilities,
          };
        }
        // scan_coverage
        if (document.scan.status !== 'completed') {
          return {
            clause,
            status: 'not_evidenced',
            reason: `The scan ended as '${document.scan.status}', so no completed test is evidenced.`,
            evidence,
            findings: mapped,
            capabilities,
          };
        }
        if (document.coverage.requested === 0) {
          return {
            clause,
            status: 'not_evidenced',
            reason: 'No scanner was requested, so no test evidence was produced.',
            evidence,
            findings: mapped,
            capabilities,
          };
        }
        if (document.coverage.failed > 0 || document.coverage.skipped > 0) {
          return {
            clause,
            status: 'not_evidenced',
            reason: `Coverage is incomplete: ${document.coverage.completed} of ${document.coverage.requested} requested scanners completed, ${document.coverage.failed} failed and ${document.coverage.skipped} did not run.`,
            evidence: [
              `scan ${document.scan.id}: ${document.coverage.completed}/${document.coverage.requested} scanners completed`,
            ],
            findings: mapped,
            capabilities,
          };
        }
        if (unverifiedCapabilities.length > 0) {
          return {
            clause,
            status: 'not_evidenced',
            reason: `Evidence incomplete: ${unverifiedCapabilities.map(describeCapability).join('; ')}.`,
            evidence: [
              `scan ${document.scan.id}: ${document.coverage.completed}/${document.coverage.requested} scanners completed`,
              ...capabilityEvidence(unverifiedCapabilities),
            ],
            findings: mapped,
            capabilities,
          };
        }
        return {
          clause,
          status: 'met',
          reason: `The scan completed with ${document.coverage.completed} of ${document.coverage.requested} requested scanners completed.`,
          evidence: [
            `scan ${document.scan.id}: ${document.coverage.completed}/${document.coverage.requested} scanners completed, ${count(document.findings.length, 'finding')}`,
            ...capabilityEvidence(scannerCapabilities),
          ],
          findings: mapped,
          capabilities,
        };
      }

      // A finding clause.
      for (const finding of mapped) evidence.push(findingPointer(finding));
      for (const entry of capabilities) evidence.push(`capability ${describeCapability(entry)}`);

      if (open.length > 0) {
        return {
          clause,
          status: 'not_met',
          reason: `${count(open.length, 'open finding')} mapped to this clause (${stateCountsOf(open)}).`,
          evidence,
          findings: mapped,
          capabilities,
        };
      }
      if (unknownState.length > 0) {
        return {
          clause,
          status: 'not_evidenced',
          reason: `${count(unknownState.length, 'finding')} mapped to this clause ${unknownState.length === 1 ? 'has' : 'have'} state unknown: the analysis did not reach them.`,
          evidence,
          findings: mapped,
          capabilities,
        };
      }
      if (clause.capabilities.length === 0) {
        return {
          clause,
          status: 'not_evidenced',
          reason: 'No scanner in this run produces evidence for this clause.',
          evidence,
          findings: mapped,
          capabilities,
        };
      }
      const unverified = capabilities.filter((entry) => !capabilityVerified(entry));
      if (unverified.length > 0) {
        return {
          clause,
          status: 'not_evidenced',
          reason: `Evidence incomplete: ${unverified.map(describeCapability).join('; ')}.`,
          evidence,
          findings: mapped,
          capabilities,
        };
      }
      if (clause.requiresArtefact === 'sbom' && artefacts.sbom.status !== 'met') {
        return {
          clause,
          status: 'not_evidenced',
          reason: `The SBOM artefact is not complete: ${artefacts.sbom.reason}`,
          evidence: [...evidence, ...artefacts.sbom.evidence],
          findings: mapped,
          capabilities,
        };
      }
      const notOpen = mapped.filter((finding) => !OPEN_STATES.has(finding.state));
      return {
        clause,
        status: 'met',
        reason:
          `Evidence complete: ${clause.capabilities.join(', ')} completed; no open finding mapped to this clause` +
          (notOpen.length > 0 ? `; ${count(notOpen.length, 'finding')} mapped ${notOpen.length === 1 ? 'is' : 'are'} not open (${stateCountsOf(notOpen)}).` : '.'),
        evidence,
        findings: mapped,
        capabilities,
      };
    });

    const summary: Record<ClauseStatus, number> = {
      met: 0,
      not_met: 0,
      not_applicable: 0,
      not_evidenced: 0,
    };
    for (const entry of clauses) summary[entry.status] += 1;

    return {
      framework,
      label: ANNEX_FRAMEWORK_LABELS[framework],
      clauses,
      summary,
    };
  });

  const coverage: AnnexCoverage = {
    requested: document.coverage.requested,
    completed: document.coverage.completed,
    skipped: document.coverage.skipped,
    failed: document.coverage.failed,
    complete:
      document.coverage.requested > 0 &&
      document.coverage.failed === 0 &&
      document.coverage.skipped === 0,
    scanners: document.scanners.map((scanner) => ({
      id: scanner.id,
      version: scanner.version,
      status: scanner.status,
      skipReason: scanner.skipReason,
      failureKind: scanner.failureKind,
      reason: scanner.reason,
      findings: scanner.findings,
    })),
    capabilities: capabilityRows(document).map((row) => ({ ...row, scanners: [...row.scanners] })),
  };

  return {
    schema: CONFORMANCE_ANNEX_SCHEMA,
    generatedAt: options.generatedAt ?? new Date().toISOString(),
    disclaimer: ANNEX_DISCLAIMER,
    statusMeaning: { ...CLAUSE_STATUS_MEANING },
    scan: document.scan,
    engine: document.engine,
    coverage,
    findings,
    sbom,
    container,
    artefacts,
    frameworks: sections,
    limits: limitsFor(document, findings, artefacts),
  };
}

function statusCell(entry: AnnexClauseEvidence): string {
  if (entry.clause.kind === 'process') return `not evidenced: ${entry.reason}`;
  if (entry.status === 'not_met') {
    const open = entry.findings.filter((finding) => OPEN_STATES.has(finding.state));
    const ids = open.slice(0, 3).map((finding) => finding.id);
    return `${count(open.length, 'open finding')}: ${ids.join(', ')}${open.length > 3 ? ', …' : ''}`;
  }
  if (entry.status === 'met') {
    if (entry.clause.kind === 'artefact') return entry.evidence[0] ?? entry.reason;
    const notOpen = entry.findings.filter((finding) => !OPEN_STATES.has(finding.state));
    return (
      `evidence: ${entry.clause.capabilities.join(', ')} complete; 0 open findings` +
      (notOpen.length > 0 ? `; ${count(notOpen.length, 'finding')} not open` : '')
    );
  }
  return entry.reason;
}

/**
 * The annex as Markdown, for an evidence pack.
 *
 * Sections run gaps-first: the disclaimer, what the run did not cover, what the
 * table could not place, then the artefacts and the clause tables. A reader who
 * stops after the first screen has read the limits rather than the good news.
 * The full SBOM component list is an appendix at the end, so a large bill of
 * materials does not push the clause tables out of reach.
 */
export function renderAnnexMarkdown(annex: ConformanceAnnex): string {
  const lines: string[] = [];
  const target = annex.scan.target.value ?? '(target not recorded)';

  lines.push(`# Conformance annex: ${escapeCell(target)}`, '');
  lines.push(`> **${annex.disclaimer}**`, '');
  lines.push(
    `Scan \`${annex.scan.id}\` ran against ${escapeCell(target)} (${annex.scan.target.kind}). ` +
      `It started ${annex.scan.startedAt ?? 'at a time the record does not name'} and ended ${annex.scan.completedAt ?? 'without a recorded end'}.`,
  );
  lines.push(
    `Engine arniko ${annex.engine.version}, contract \`${annex.engine.contract}\`. Annex schema \`${annex.schema}\`, generated ${annex.generatedAt}.`,
  );
  lines.push('');

  lines.push('## Status vocabulary', '');
  lines.push('| Status | Meaning |');
  lines.push('| --- | --- |');
  for (const status of CLAUSE_STATUSES) {
    lines.push(`| \`${status}\` | ${escapeCell(annex.statusMeaning[status])} |`);
  }
  lines.push('');

  lines.push('## Limits of this document', '');
  for (const limit of annex.limits) lines.push(`- ${oneLine(limit)}`);
  lines.push('');

  lines.push('## Coverage: which scanners ran', '');
  lines.push(
    `${annex.coverage.completed} of ${annex.coverage.requested} requested scanners completed; ` +
      `${annex.coverage.failed} failed; ${annex.coverage.skipped} did not run. ` +
      `Coverage is ${annex.coverage.complete ? 'complete' : 'incomplete'}.`,
  );
  lines.push('');
  lines.push('| Scanner | Version | Status | Findings | Reason |');
  lines.push('| --- | --- | --- | --- | --- |');
  for (const scanner of annex.coverage.scanners) {
    const detail = scanner.reason ?? scanner.failureKind ?? scanner.skipReason ?? '-';
    lines.push(
      `| ${escapeCell(scanner.id)} | ${escapeCell(scanner.version ?? '-')} | ${scanner.status} | ${scanner.findings} | ${escapeCell(detail)} |`,
    );
  }
  lines.push('');
  if (annex.coverage.capabilities.length > 0) {
    lines.push('| Capability | Status | Scanners | Reason |');
    lines.push('| --- | --- | --- | --- |');
    for (const capability of annex.coverage.capabilities) {
      lines.push(
        `| ${escapeCell(capability.id)} | ${capability.status} | ${escapeCell(capability.scanners.join(', ') || '-')} | ${escapeCell(capability.reason ?? '-')} |`,
      );
    }
    lines.push('');
  }

  lines.push('## Findings: reachability split', '');
  const r = annex.findings.reachability;
  lines.push(
    `${count(annex.findings.total, 'finding')}: ${r.exploitable} exploitable, ${r.reachable} reachable, ${r.present} present, ` +
      `${r.unreachable} unreachable, ${r.not_applicable} not applicable, ${r.unknown} unknown. ` +
      `${r.open} open (present, reachable or exploitable); ${r.notOpen} not open; ${annex.findings.suppressed} suppressed.`,
  );
  lines.push('');
  lines.push('| State | Findings |');
  lines.push('| --- | --- |');
  for (const state of ['exploitable', 'reachable', 'present', 'unreachable', 'not_applicable', 'unknown'] as const) {
    lines.push(`| ${state} | ${annex.findings.byState[state]} |`);
  }
  lines.push('');
  lines.push('| Severity | Findings |');
  lines.push('| --- | --- |');
  for (const severity of ['critical', 'high', 'medium', 'low', 'info'] as const) {
    lines.push(`| ${severity} | ${annex.findings.bySeverity[severity]} |`);
  }
  lines.push('');

  lines.push('### Findings with no mapping', '');
  if (annex.findings.unmapped.length === 0) {
    lines.push(
      annex.findings.total === 0
        ? 'No findings were examined, so there is nothing to place. This is not a finding that the tree is free of weakness.'
        : `Every one of the ${annex.findings.total} findings matched an entry in the mapping table.`,
    );
    lines.push('');
  } else {
    lines.push(
      `${count(annex.findings.unmapped.length, 'finding')} ${annex.findings.unmapped.length === 1 ? 'has' : 'have'} no entry in the mapping table. The fields the lookup read are listed with each, so the missing entry can be written.`,
    );
    lines.push('');
    lines.push('| Severity | State | Scanner | Rule | Title | Location | CWE | Keys tried |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const finding of annex.findings.unmapped) {
      lines.push(
        `| ${finding.severity} | ${finding.state} | ${escapeCell(finding.scanner)} | ${escapeCell(finding.rule ?? '-')} | ${escapeCell(finding.title)} | ${escapeCell(finding.location ?? '-')} | ${escapeCell(finding.cwe ?? '-')} | ${escapeCell(finding.keysTried.join(', '))} |`,
      );
    }
    lines.push('');
  }

  lines.push('## Supply-chain artefacts', '');
  lines.push('| Artefact | Status | Evidence |');
  lines.push('| --- | --- | --- |');
  lines.push(
    `| SBOM | ${annex.artefacts.sbom.status} | ${escapeCell(annex.artefacts.sbom.reason)} |`,
  );
  lines.push(
    `| Container digest | ${annex.artefacts.container.status} | ${escapeCell(annex.artefacts.container.reason)} |`,
  );
  lines.push('');

  lines.push('### Software bill of materials', '');
  if (!annex.sbom.present) {
    lines.push(annex.sbom.reason ?? 'No SBOM was supplied or generated for this run.');
    lines.push('');
  } else {
    lines.push(
      `${annex.sbom.format === 'spdx' ? 'SPDX' : 'CycloneDX'} ${annex.sbom.specVersion ?? ''} from \`${escapeCell(annex.sbom.source ?? '(source not recorded)')}\`: ` +
        `${count(annex.sbom.componentCount, 'component')}, ${annex.sbom.withHashes} with a digest, ${annex.sbom.withLicences} with a stated licence.`,
    );
    lines.push('');
    if (annex.sbom.sources.length > 0) {
      lines.push('| Source | Ecosystem | Status | Packages | Detail |');
      lines.push('| --- | --- | --- | --- | --- |');
      for (const source of annex.sbom.sources) {
        lines.push(
          `| ${escapeCell(source.file)} | ${source.ecosystem} | ${source.status} | ${source.packages} | ${escapeCell(source.detail ?? '-')} |`,
        );
      }
      lines.push('');
    }
    if (annex.sbom.unresolved.length > 0) {
      lines.push(
        `${count(annex.sbom.unresolved.length, 'dependency', 'dependencies')} the tree does not pin, so ${annex.sbom.unresolved.length === 1 ? 'it is' : 'they are'} not in the document:`,
      );
      lines.push('');
      for (const entry of annex.sbom.unresolved) {
        lines.push(
          `- ${oneLine(entry.ecosystem)} ${oneLine(entry.name)}${entry.version ? `@${oneLine(entry.version)}` : ''} (${entry.reason}): ${oneLine(entry.detail)}`,
        );
      }
      lines.push('');
    }
    for (const warning of annex.sbom.warnings) lines.push(`- note: ${oneLine(warning)}`);
    if (annex.sbom.warnings.length > 0) lines.push('');
    if (annex.sbom.components.length > 0) {
      lines.push(
        `The ${count(annex.sbom.components.length, 'component')} are listed in the appendix at the end of this document; the JSON annex carries the same list.`,
      );
      lines.push('');
    }
  }

  lines.push('### Container image', '');
  lines.push(`- Reference: ${annex.container.reference ? `\`${escapeCell(annex.container.reference)}\`` : 'not recorded'}`);
  lines.push(`- Resolved digest: ${annex.container.digest ? `\`${annex.container.digest}\`` : 'not resolved'}`);
  lines.push(`- Source: ${annex.container.source ?? 'none'}`);
  if (annex.container.reason) lines.push(`- Reason: ${oneLine(annex.container.reason)}`);
  lines.push('');

  for (const section of annex.frameworks) {
    lines.push(`## ${section.label}`, '');
    lines.push(
      `${section.summary.met} met, ${section.summary.not_met} not met, ${section.summary.not_applicable} not applicable, ${section.summary.not_evidenced} not evidenced.`,
    );
    lines.push('');
    lines.push('| Clause | Requirement | Status | Evidence |');
    lines.push('| --- | --- | --- | --- |');
    for (const entry of section.clauses) {
      lines.push(
        `| \`${escapeCell(entry.clause.id)}\` | ${escapeCell(entry.clause.title)} | **${entry.status}** | ${escapeCell(statusCell(entry))} |`,
      );
    }
    lines.push('');

    const withFindings = section.clauses.filter((entry) => entry.findings.length > 0);
    if (withFindings.length > 0) {
      lines.push('### Findings mapped to clauses', '');
      for (const entry of withFindings) {
        lines.push(
          `- **\`${entry.clause.id}\` — ${entry.clause.title} — ${entry.status}.** ${oneLine(entry.reason)}`,
        );
        for (const finding of entry.findings) {
          lines.push(
            `  - \`${finding.id}\` — ${finding.severity} — ${finding.state} — ${finding.scanner} — rule \`${finding.rule ?? 'none'}\` — \`${finding.location ?? 'no location'}\` — ${oneLine(finding.title)}`,
          );
        }
      }
      lines.push('');
    }

    if (section.clauses.length > 0) {
      lines.push('### Clause sources', '');
      for (const entry of section.clauses) {
        lines.push(`- \`${entry.clause.id}\` — ${entry.clause.title} ([source](${entry.clause.source}))`);
      }
      lines.push('');
    }
  }

  lines.push('## What this document does not say', '');
  lines.push(
    'A clause marked met means the evidence this run produces for it is present and complete, and no open finding maps to it. The requirement may be met by other means, and this document does not assess that.',
  );
  lines.push(
    'A clause marked not_evidenced is not a finding that the clause is unmet. It means this run does not hold the evidence to decide it.',
  );
  lines.push(
    'A finding mapped to a clause is evidence to take to an auditor. It is not a certification, an audit opinion or a declaration of conformity.',
  );
  lines.push('');

  if (annex.sbom.present && annex.sbom.components.length > 0) {
    lines.push('## Appendix: SBOM components', '');
    lines.push(
      `${count(annex.sbom.components.length, 'component')} from ${annex.sbom.format === 'spdx' ? 'SPDX' : 'CycloneDX'} ${annex.sbom.specVersion ?? ''}`.trim() +
        `, as recorded in the JSON annex.`,
    );
    lines.push('');
    lines.push('| Component | Version | PURL | Licence | Hashes |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const component of annex.sbom.components) {
      lines.push(
        `| ${escapeCell(component.name)} | ${escapeCell(component.version)} | ${escapeCell(component.purl)} | ${escapeCell(component.licences.length > 0 ? component.licences.join(', ') : '-')} | ${component.hashes} |`,
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

/** One block for a terminal: coverage, findings, artefacts, then one line per framework. */
export function renderAnnexSummary(annex: ConformanceAnnex): string {
  const lines: string[] = [];
  lines.push(
    `${annex.coverage.completed}/${annex.coverage.requested} scanners completed, ${annex.coverage.failed} failed, ${annex.coverage.skipped} skipped` +
      (annex.coverage.complete ? '' : ' (coverage incomplete)'),
  );
  const r = annex.findings.reachability;
  lines.push(
    `${annex.findings.total} findings: ${r.exploitable} exploitable, ${r.reachable} reachable, ${r.present} present, ${r.unreachable} unreachable, ${r.not_applicable} not applicable, ${r.unknown} unknown; ${annex.findings.unmapped.length} unmapped`,
  );
  lines.push(
    `SBOM ${annex.artefacts.sbom.status}; container digest ${annex.artefacts.container.status}`,
  );
  for (const section of annex.frameworks) {
    lines.push(
      `  ${section.framework}: ${section.summary.met} met, ${section.summary.not_met} not met, ${section.summary.not_applicable} not applicable, ${section.summary.not_evidenced} not evidenced`,
    );
  }
  return lines.join('\n');
}
