/**
 * Validation: a document that fails the schema is a bug, not a warning.
 *
 * The schema is compiled with ajv once per process and applied to every
 * document before it is written anywhere. On top of the schema this checks the
 * invariants JSON Schema cannot express — the counts agree with the arrays, the
 * recorded verdict agrees with the finding's state — and raises
 * `ContractValidationError`, which callers are expected to let fail the run.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Ajv2020, type AnySchema, type ErrorObject, type ValidateFunction } from 'ajv/dist/2020.js';
import {
  CAPABILITY_STATUSES,
  CONTRACT_V3_VERSION,
  FINDING_STATES,
  SEVERITIES,
  hasDynamicEvidence,
  type AnyContractDocument,
  type ContractDocument,
  type ContractDocumentV3,
} from './types.js';

const SCHEMA_PATH = new URL('../../schema/findings-2.schema.json', import.meta.url);
const SCHEMA_V3_PATH = new URL('../../schema/findings-3.schema.json', import.meta.url);

export class ContractValidationError extends Error {
  readonly issues: string[];

  constructor(issues: string[], readonly version: 2 | 3 = 2) {
    super(`the document does not satisfy arniko.findings/${version}:\n- ${issues.join('\n- ')}`);
    this.name = 'ContractValidationError';
    this.issues = issues;
  }
}

let compiled: ValidateFunction | null = null;
let compiledV3: ValidateFunction | null = null;
let warming: Promise<void> | null = null;

function compile(schemaPath: URL): ValidateFunction {
  const schema = JSON.parse(readFileSync(fileURLToPath(schemaPath), 'utf8')) as AnySchema;
  const ajv = new Ajv2020({ allErrors: true, strict: true, allowUnionTypes: true });
  return ajv.compile(schema);
}

/** The compiled schema for major 3, read from the published file. */
function validatorV3(): ValidateFunction {
  if (compiledV3) return compiledV3;
  compiledV3 = compile(SCHEMA_V3_PATH);
  return compiledV3;
}

/** The compiled schema. Read from disk so the published file is the one enforced. */
function validator(): ValidateFunction {
  if (compiled) return compiled;
  const schema = JSON.parse(readFileSync(fileURLToPath(SCHEMA_PATH), 'utf8')) as AnySchema;
  const ajv = new Ajv2020({ allErrors: true, strict: true, allowUnionTypes: true });
  const validate = ajv.compile(schema);
  compiled = validate;
  return validate;
}

/**
 * Compiles the schema now instead of when the first document needs it.
 *
 * The compile is about 90 ms of CPU and it has to happen once per process. A
 * scan spends seconds waiting on the scanners, so the compile belongs in that
 * window rather than after it: a caller that knows it will produce a document
 * calls this before it starts work, and the cost overlaps work that is already
 * happening. Nothing here is required for the compile to be correct — a caller
 * that never warms it still gets a compiled validator on first use.
 */
export function warmContractValidator(): void {
  if (warming) return;
  warming = new Promise<void>((resolve) => {
    setImmediate(() => {
      try {
        validator();
      } catch {
        // A schema that will not compile fails at the point of use, where the
        // error names the document. Raising it from a warm-up would report a
        // scan failure with no scan behind it.
      }
      resolve();
    });
  });
}


function describe(error: ErrorObject): string {
  const path = error.instancePath === '' ? '(root)' : error.instancePath;
  const extra =
    error.keyword === 'required'
      ? ` missing '${String((error.params as { missingProperty?: string }).missingProperty ?? '')}'`
      : error.keyword === 'enum' || error.keyword === 'const'
        ? ` ${error.message ?? ''}`
        : '';
  return `${path}: ${error.keyword}${extra}`;
}

/** Every way the document fails the contract. Empty means valid. */
export function contractIssues(document: unknown): string[] {
  const validate = validator();
  if (!validate(document)) {
    return (validate.errors ?? []).map(describe);
  }
  return semanticIssues(document as ContractDocument);
}

/**
 * Invariants the schema cannot state: counts against arrays, one verdict per
 * finding, and coverage that adds up. A document that passes JSON Schema but
 * fails these is still a lie, so it still fails.
 */
export function semanticIssues(document: ContractDocument, version: 2 | 3 = 2): string[] {
  const issues: string[] = [];

  const severity = Object.fromEntries(SEVERITIES.map((key) => [key, 0])) as Record<string, number>;
  const states = Object.fromEntries(FINDING_STATES.map((key) => [key, 0])) as Record<string, number>;

  const binderIds = new Set(document.engine.binders.map((binder) => binder.id));
  const bindingIds = new Set<string>();
  for (const [index, binding] of document.bindings.entries()) {
    if (bindingIds.has(binding.id)) {
      issues.push(`/bindings/${index}/id: ${binding.id} is recorded twice`);
    }
    bindingIds.add(binding.id);
    // A binding exists because a binder proposed it: recording the edge without
    // recording the binder loses the provenance the route depends on.
    if (!binderIds.has(binding.proposer.id)) {
      issues.push(
        `/bindings/${index}/proposer/id: ${binding.proposer.id} is not among the registered binders`,
      );
    }
  }
  if (document.bindings.length > 0 && document.engine.binders.length === 0) {
    issues.push('/engine/binders: a document with bindings must record the binders that proposed them');
  }

  // Policy is the record that a scan was filtered rather than narrow. A rule
  // that matched nothing, or a total that disagrees with the rules, would make
  // the record as untrustworthy as its absence.
  if (document.policy) {
    const seen = new Set<string>();
    let suppressed = 0;
    let escalated = 0;
    for (const [index, rule] of document.policy.rules.entries()) {
      if (seen.has(rule.ruleId)) {
        issues.push(`/policy/rules/${index}/ruleId: ${rule.ruleId} is recorded twice`);
      }
      seen.add(rule.ruleId);
      if (rule.matched < 1) {
        issues.push(`/policy/rules/${index}/matched: a rule that matched nothing must not be recorded`);
      }
      if (rule.action === 'suppress') suppressed += rule.matched;
      else escalated += rule.matched;
    }
    if (document.policy.suppressed !== suppressed) {
      issues.push('/policy/suppressed: does not equal the findings its suppress rules record');
    }
    if (document.policy.escalated !== escalated) {
      issues.push('/policy/escalated: does not equal the findings its escalate rules record');
    }
  }

  for (const [index, finding] of document.findings.entries()) {
    severity[finding.severity] = (severity[finding.severity] ?? 0) + 1;
    states[finding.state] = (states[finding.state] ?? 0) + 1;

    if (finding.judgement.verdict !== finding.state) {
      issues.push(
        `/findings/${index}/judgement/verdict: ${finding.judgement.verdict} contradicts state ${finding.state}`,
      );
    }
    if (finding.state === 'reachable' && !finding.path) {
      issues.push(`/findings/${index}/path: a reachable finding needs a recorded path`);
    }
    if (finding.judgement.judges.length === 0) {
      issues.push(`/findings/${index}/judgement/judges: a verdict with no recorded judge cannot be re-derived`);
    }

    const inferred = finding.path?.hops.filter((hop) => hop.inference === 'inferred') ?? [];
    if (finding.path && finding.path.inferredEdges !== inferred.length) {
      issues.push(
        `/findings/${index}/path/inferredEdges: ${finding.path.inferredEdges} does not match ${inferred.length} inferred hops`,
      );
    }
    for (const hop of inferred) {
      if (!hop.bindingId) {
        issues.push(`/findings/${index}/path: an inferred hop into ${hop.qualifiedName} names no binding`);
      } else if (!bindingIds.has(hop.bindingId)) {
        issues.push(
          `/findings/${index}/path: inferred hop names ${hop.bindingId}, which is not in the bindings list`,
        );
      }
    }

    // exploitable always means a route a human can walk. A path that only
    // exists because a model asserted an edge is reachable at most, until
    // verification executes and lands as executable proof.
    if (version === 2) {
      if (finding.state === 'exploitable' && finding.judgement.rule !== 'executable_proof') {
        issues.push(`/findings/${index}/judgement/rule: exploitable must resolve through executable proof`);
      }
      if (finding.state === 'exploitable' && inferred.length > 0 && finding.stateSupport.kind !== 'executable_proof') {
        issues.push(`/findings/${index}/state: an inferred route cannot be called exploitable`);
      }
    }
    // Major 3 widens the invariant by exactly one arm: executed proof, or an
    // oracle's dynamic evidence that carries transcripts and a digest. Neither
    // is a state the schema alone can tell apart from a hand-written claim, so
    // the same rule is restated here on the parsed finding.
    if (version === 3 && finding.state === 'exploitable') {
      const dynamicArm = hasDynamicEvidence(finding);
      if (!dynamicArm && finding.stateSupport.kind !== 'executable_proof') {
        issues.push(`/findings/${index}/state: exploitable requires executable proof or oracle dynamic evidence`);
      }
    }
  }

  if (document.summary.total !== document.findings.length) {
    issues.push(`/summary/total: ${document.summary.total} does not match ${document.findings.length} findings`);
  }
  for (const key of SEVERITIES) {
    if (document.summary[key] !== severity[key]) {
      issues.push(`/summary/${key}: ${document.summary[key]} does not match the findings`);
    }
  }
  for (const key of FINDING_STATES) {
    if (document.states[key] !== states[key]) {
      issues.push(`/states/${key}: ${document.states[key]} does not match the findings`);
    }
  }

  const counts = { completed: 0, skipped: 0, failed: 0 };
  for (const scanner of document.scanners) counts[scanner.status] += 1;
  if (document.coverage.requested !== document.scanners.length) {
    issues.push(`/coverage/requested: ${document.coverage.requested} does not match ${document.scanners.length} scanners`);
  }
  for (const status of ['completed', 'skipped', 'failed'] as const) {
    if (document.coverage[status] !== counts[status]) {
      issues.push(`/coverage/${status}: ${document.coverage[status]} does not match the scanner list`);
    }
  }
  // Suppression has to add up the same way, and a `vex` exclusion has to have
  // changed the state: a refuted claim that still reads as a claim is the
  // contradiction this check exists to stop.
  const suppressed = { baseline: 0, inline: 0, vex: 0 };
  for (const [index, finding] of document.findings.entries()) {
    const record = finding.suppression;
    if (!record) continue;
    suppressed[record.kind] += 1;
    if (record.expires && Date.parse(record.expires) <= Date.parse(record.recordedAt)) {
      issues.push(`/findings/${index}/suppression/expires: ${record.expires} is not after ${record.recordedAt}`);
    }
    if (record.kind === 'vex') {
      if (finding.state !== 'not_applicable') {
        issues.push(`/findings/${index}/state: a VEX exclusion must leave the finding not_applicable, not ${finding.state}`);
      }
      if (finding.stateSupport.kind !== 'exclusion_rule' || finding.stateSupport.ref !== record.source) {
        issues.push(`/findings/${index}/stateSupport: a VEX exclusion must cite ${record.source} as its excluding rule`);
      }
    }
  }
  // The block is optional in the schema so a document written before it existed
  // still validates; a finding that carries a record and a document that does not
  // account for it is a contradiction either way.
  const accounted = suppressed.baseline + suppressed.inline + suppressed.vex;
  if (!document.suppressions) {
    if (accounted > 0) {
      issues.push(`/suppressions: ${accounted} findings carry a suppression and the document has no accounting block`);
    }
  } else {
    if (document.suppressions.total !== accounted) {
      issues.push(`/suppressions/total: ${document.suppressions.total} does not match ${accounted} findings carrying a suppression`);
    }
    for (const kind of ['baseline', 'inline', 'vex'] as const) {
      if (document.suppressions[kind] !== suppressed[kind]) {
        issues.push(`/suppressions/${kind}: ${document.suppressions[kind]} does not match the findings`);
      }
    }
  }

  const skipped = document.scanners.filter((scanner) => scanner.status === 'skipped').map((scanner) => scanner.id);
  const failed = document.scanners.filter((scanner) => scanner.status === 'failed').map((scanner) => scanner.id);
  if (skipped.join(',') !== [...document.coverage.skippedScanners].sort().join(',')) {
    issues.push('/coverage/skippedScanners: does not name the skipped scanners');
  }
  if (failed.join(',') !== [...document.coverage.failedScanners].sort().join(',')) {
    issues.push('/coverage/failedScanners: does not name the failed scanners');
  }

  // Capability coverage invariants: when the block is present all four fields
  // must agree with the scanner rows and findings. An absent block is allowed
  // for documents written before it existed, and `scanVerdict` reads it as
  // inconclusive rather than clean.
  const coverage = document.coverage;
  const hasCapabilities =
    coverage.capabilities !== undefined ||
    coverage.inScope !== undefined ||
    coverage.complete !== undefined ||
    coverage.unverified !== undefined;
  if (hasCapabilities) {
    if (
      !Array.isArray(coverage.capabilities) ||
      !Array.isArray(coverage.inScope) ||
      typeof coverage.complete !== 'boolean' ||
      !Array.isArray(coverage.unverified)
    ) {
      issues.push('/coverage: capability coverage requires capabilities, inScope, complete and unverified together');
    } else {
      const statuses = new Set<string>(CAPABILITY_STATUSES);
      const ids = coverage.capabilities.map((capability) => capability.id);
      if (new Set(ids).size !== ids.length) {
        issues.push('/coverage/capabilities: duplicate capability ids');
      }
      for (const capability of coverage.capabilities) {
        if (!statuses.has(capability.status)) {
          issues.push(`/coverage/capabilities/${capability.id}: unknown status '${capability.status}'`);
        }
        if (!Array.isArray(capability.scanners) || capability.scanners.length === 0) {
          issues.push(`/coverage/capabilities/${capability.id}: must name at least one scanner`);
        }
        if (capability.status === 'ran_clean') {
          for (const scannerId of capability.scanners) {
            const row = document.scanners.find((scanner) => scanner.id === scannerId);
            if (!row || row.status !== 'completed') {
              issues.push(`/coverage/capabilities/${capability.id}: ran_clean requires every contributing scanner to be completed (${scannerId})`);
            }
          }
        }
        if (capability.status === 'findings') {
          const hasFinding = document.findings.some((finding) =>
            capability.scanners.includes(finding.scanner),
          );
          if (!hasFinding) {
            issues.push(`/coverage/capabilities/${capability.id}: findings requires at least one finding from its scanners`);
          }
        }
        if (capability.status === 'binary_corrupt') {
          const corrupt = capability.scanners.some((scannerId) => {
            const row = document.scanners.find((scanner) => scanner.id === scannerId);
            return row?.status === 'failed' && row.failureKind === 'version_unverified';
          });
          if (!corrupt) {
            issues.push(`/coverage/capabilities/${capability.id}: binary_corrupt requires a failed scanner with version_unverified`);
          }
        }
        if (capability.status === 'version_unsupported') {
          const unsupported = capability.scanners.some((scannerId) => {
            const row = document.scanners.find((scanner) => scanner.id === scannerId);
            return row?.status === 'skipped' && row.skipReason === 'version_unsupported';
          });
          if (!unsupported) {
            issues.push(`/coverage/capabilities/${capability.id}: version_unsupported requires a skipped scanner with version_unsupported`);
          }
        }
      }
      const sortedIds = [...ids].sort();
      if (JSON.stringify(coverage.inScope) !== JSON.stringify(sortedIds)) {
        issues.push('/coverage/inScope: must list every capability id in sorted order');
      }
      const expectedUnverified = coverage.capabilities
        .filter((capability) => capability.status !== 'ran_clean' && capability.status !== 'findings')
        .map((capability) => capability.id)
        .sort();
      if (JSON.stringify(coverage.unverified) !== JSON.stringify(expectedUnverified)) {
        issues.push('/coverage/unverified: must list every non-verified capability id in sorted order');
      }
      const expectedComplete = expectedUnverified.length === 0 && coverage.capabilities.length > 0;
      if (coverage.complete !== expectedComplete) {
        issues.push(`/coverage/complete: must be ${expectedComplete} for the listed capabilities`);
      }
      if (coverage.complete === true) {
        for (const capability of coverage.capabilities) {
          if (capability.status !== 'ran_clean' && capability.status !== 'findings') {
            issues.push(`/coverage/complete: cannot be true while ${capability.id} is ${capability.status}`);
          }
        }
      }
    }
  }

  // Capability coverage invariants: when the block is present all four fields
  // must agree with the scanner rows and findings. An absent block is allowed
  // for documents written before it existed, and `scanVerdict` reads it as
  // inconclusive rather than clean.
  const coverage = document.coverage;
  const hasCapabilities =
    coverage.capabilities !== undefined ||
    coverage.inScope !== undefined ||
    coverage.complete !== undefined ||
    coverage.unverified !== undefined;
  if (hasCapabilities) {
    if (
      !Array.isArray(coverage.capabilities) ||
      !Array.isArray(coverage.inScope) ||
      typeof coverage.complete !== 'boolean' ||
      !Array.isArray(coverage.unverified)
    ) {
      issues.push('/coverage: capability coverage requires capabilities, inScope, complete and unverified together');
    } else {
      const statuses = new Set<string>(CAPABILITY_STATUSES);
      const ids = coverage.capabilities.map((capability) => capability.id);
      if (new Set(ids).size !== ids.length) {
        issues.push('/coverage/capabilities: duplicate capability ids');
      }
      for (const capability of coverage.capabilities) {
        if (!statuses.has(capability.status)) {
          issues.push(`/coverage/capabilities/${capability.id}: unknown status '${capability.status}'`);
        }
        if (!Array.isArray(capability.scanners) || capability.scanners.length === 0) {
          issues.push(`/coverage/capabilities/${capability.id}: must name at least one scanner`);
        }
        if (capability.status === 'ran_clean') {
          for (const scannerId of capability.scanners) {
            const row = document.scanners.find((scanner) => scanner.id === scannerId);
            if (!row || row.status !== 'completed') {
              issues.push(`/coverage/capabilities/${capability.id}: ran_clean requires every contributing scanner to be completed (${scannerId})`);
            }
          }
        }
        if (capability.status === 'findings') {
          const hasFinding = document.findings.some((finding) =>
            capability.scanners.includes(finding.scanner),
          );
          if (!hasFinding) {
            issues.push(`/coverage/capabilities/${capability.id}: findings requires at least one finding from its scanners`);
          }
        }
        if (capability.status === 'binary_corrupt') {
          const corrupt = capability.scanners.some((scannerId) => {
            const row = document.scanners.find((scanner) => scanner.id === scannerId);
            return row?.status === 'failed' && row.failureKind === 'version_unverified';
          });
          if (!corrupt) {
            issues.push(`/coverage/capabilities/${capability.id}: binary_corrupt requires a failed scanner with version_unverified`);
          }
        }
        if (capability.status === 'version_unsupported') {
          const unsupported = capability.scanners.some((scannerId) => {
            const row = document.scanners.find((scanner) => scanner.id === scannerId);
            return row?.status === 'skipped' && row.skipReason === 'version_unsupported';
          });
          if (!unsupported) {
            issues.push(`/coverage/capabilities/${capability.id}: version_unsupported requires a skipped scanner with version_unsupported`);
          }
        }
      }
      const sortedIds = [...ids].sort();
      if (JSON.stringify(coverage.inScope) !== JSON.stringify(sortedIds)) {
        issues.push('/coverage/inScope: must list every capability id in sorted order');
      }
      const expectedUnverified = coverage.capabilities
        .filter((capability) => capability.status !== 'ran_clean' && capability.status !== 'findings')
        .map((capability) => capability.id)
        .sort();
      if (JSON.stringify(coverage.unverified) !== JSON.stringify(expectedUnverified)) {
        issues.push('/coverage/unverified: must list every non-verified capability id in sorted order');
      }
      const expectedComplete = expectedUnverified.length === 0 && coverage.capabilities.length > 0;
      if (coverage.complete !== expectedComplete) {
        issues.push(`/coverage/complete: must be ${expectedComplete} for the listed capabilities`);
      }
      if (coverage.complete === true) {
        for (const capability of coverage.capabilities) {
          if (capability.status !== 'ran_clean' && capability.status !== 'findings') {
            issues.push(`/coverage/complete: cannot be true while ${capability.id} is ${capability.status}`);
          }
        }
      }
    }
  }

  // The file census: every source file the analysis saw is either indexed or in
  // one group of not-analysed, and the two add up. A census that does not add up
  // is a subset nobody can compute.
  const analysis = document.coverage.analysis;
  if (analysis) {
    const grouped = analysis.notAnalysed.reduce((total, group) => total + group.count, 0);
    if (analysis.indexed + grouped !== analysis.seen) {
      issues.push(
        `/coverage/analysis: ${analysis.indexed} indexed plus ${grouped} not analysed does not equal ${analysis.seen} seen`,
      );
    }
    for (const group of analysis.notAnalysed) {
      if (group.count < group.files.length) {
        issues.push(`/coverage/analysis/${group.reason}: count is smaller than the files it names`);
      }
    }
  }

  return issues;
}

/** Validates and narrows, throwing `ContractValidationError` otherwise. */
export function assertContractDocument(document: unknown): asserts document is ContractDocument {
  const issues = contractIssues(document);
  if (issues.length > 0) throw new ContractValidationError(issues);
}

/** Whether an untyped value names major 3, by its discriminator or its schema string. */
function isMajor3(document: unknown): boolean {
  if (typeof document !== 'object' || document === null) return false;
  const candidate = document as { schema_version?: unknown; schema?: unknown };
  return candidate.schema_version === 3 || candidate.schema === CONTRACT_V3_VERSION;
}

/**
 * Issues for a major-3 document: the published schema first, then the same
 * semantic checks as major 2 with the dynamic-evidence arm of `exploitable`
 * understood. A document claiming `exploitable` with neither an executed proof
 * nor oracle evidence fails both layers.
 */
export function contractIssuesV3(document: unknown): string[] {
  const validate = validatorV3();
  if (!validate(document)) {
    return (validate.errors ?? []).map(describe);
  }
  return semanticIssues(document as unknown as ContractDocument, 3);
}

/**
 * Read a document of either major: select the validator on the discriminator,
 * validate, and return the narrowed document. A document that passes nothing
 * throws `ContractValidationError` naming the version it claimed.
 */
export function readContractDocument(document: unknown): AnyContractDocument {
  if (isMajor3(document)) {
    const issues = contractIssuesV3(document);
    if (issues.length > 0) throw new ContractValidationError(issues, 3);
    return document as ContractDocumentV3;
  }
  const issues = contractIssues(document);
  if (issues.length > 0) throw new ContractValidationError(issues, 2);
  return document as ContractDocument;
}
