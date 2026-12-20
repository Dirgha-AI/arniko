/**
 * `arniko engage` and `arniko attack` - the engagement and attack-pack commands.
 *
 * `engage demo` runs the offline demo against the local dast-app fixture and
 * returns its exit code. `engage run --plan <file.json>` verifies the plan's
 * mandate, runs every step through the engagement runner with the real HTTP
 * collector, and prints a receipt head hash. `attack` is dry-run only: it loads
 * the shipped DAST packs, finds the one whose class (or id) matches, and prints
 * the probes it would send. It issues zero requests, and refuses any invocation
 * without `--dry-run` rather than guessing.
 */

import { readFileSync } from 'node:fs';
import { shippedDastPacks } from '../dast/load.js';
import { DastPackError } from '../dast/validate.js';
import type { DastPack } from '../dast/types.js';
import type { AttackProbe } from '../oracle/types.js';
import { createHttpCollector, createTimingSampler } from '../oracle/collect.js';
import { parseMandate, verifyMandate, type PublicKeyResolver } from '../scope/mandate.js';
import { createInMemoryRateCounter, inScope } from '../scope/scope.js';
import type { Mandate, ScopeRequest, ScopeVerdict } from '../scope/types.js';
import { runOfflineDemo } from './demo.js';
import type { EngagementPlan, PlanStep, RunEngagementOptions, StepRecord } from './plan.js';
import { buildEngagementReceipt, type ReceiptStepInput } from './receipt.js';
import { renderEngagementReport } from './report.js';
import { readEngagement } from './store.js';
import { ENGAGE_EXIT, type EngagementStep } from './types.js';
import type { OracleReason } from '../oracle/types.js';
import { runEngagement } from './run.js';

const ENGAGE_USAGE =
  'Usage: arniko engage demo [--offline]\n' +
  '       arniko engage run --plan <file.json> [--store <dir>] [--pubkey <file.pem>]\n' +
  '       arniko engage report --store <dir> --id <engagementId>\n' +
  '  demo             run the offline demo against the local dast-app fixture\n' +
  '  run              verify the plan mandate, run its steps and print the receipt head\n' +
  '  report           render the stored engagement report with its receipt chain\n' +
  '  --offline        the demo runs offline (it always does; accepted for clarity)\n' +
  '  --plan <file>    EngagementPlan JSON: {version,id,mandate,steps}\n' +
  '  --store <dir>    engagement store directory (default: .arniko/engagements)\n' +
  '  --id <id>        stored engagement id for report\n' +
  '  --pubkey <file>  Ed25519 public key PEM that verifies the mandate';

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function validatePlanShape(raw: unknown): {
  id: string;
  mandateInput: unknown;
  steps: PlanStep[];
} {
  if (!isRecord(raw)) throw new Error('plan must be a JSON object');
  if (raw.version !== 1) throw new Error(`plan.version must be 1, got ${JSON.stringify(raw.version)}`);
  if (typeof raw.id !== 'string' || raw.id.trim() === '') {
    throw new Error('plan.id must be a non-empty string');
  }
  if (!isRecord(raw.mandate)) throw new Error('plan.mandate must be an object');
  if (!Array.isArray(raw.steps)) throw new Error('plan.steps must be an array');

  const steps: PlanStep[] = raw.steps.map((entry, index) => {
    const where = `plan.steps[${index}]`;
    if (!isRecord(entry)) throw new Error(`${where} must be an object`);
    if (typeof entry.id !== 'string' || entry.id.trim() === '') {
      throw new Error(`${where}.id must be a non-empty string`);
    }
    if (typeof entry.class !== 'string' || entry.class.trim() === '') {
      throw new Error(`${where}.class must be a non-empty string`);
    }
    if (!isRecord(entry.probe)) throw new Error(`${where}.probe must be an object`);
    const probe = entry.probe;
    if (typeof probe.id !== 'string' || probe.id.trim() === '') {
      throw new Error(`${where}.probe.id must be a non-empty string`);
    }
    if (typeof probe.class !== 'string' || probe.class.trim() === '') {
      throw new Error(`${where}.probe.class must be a non-empty string`);
    }
    if (typeof probe.oracle !== 'string' || probe.oracle.trim() === '') {
      throw new Error(`${where}.probe.oracle must be a non-empty string`);
    }
    if (
      !isRecord(probe.request) ||
      typeof probe.request.method !== 'string' ||
      typeof probe.request.path !== 'string'
    ) {
      throw new Error(`${where}.probe.request must carry string method and path`);
    }
    return { id: entry.id, class: entry.class, probe: probe as unknown as AttackProbe };
  });

  return { id: raw.id, mandateInput: raw.mandate, steps };
}

function parsePlanJson(text: string): { id: string; mandate: Mandate; steps: PlanStep[] } {
  let raw: unknown;
  try {
    raw = JSON.parse(text) as unknown;
  } catch (error) {
    throw new Error(`not valid JSON (${error instanceof Error ? error.message : String(error)})`);
  }
  const shape = validatePlanShape(raw);
  let mandate: Mandate;
  try {
    mandate = parseMandate(shape.mandateInput);
  } catch (error) {
    throw new Error(`mandate cannot be verified (${error instanceof Error ? error.message : String(error)})`);
  }
  return { id: shape.id, mandate, steps: shape.steps };
}

interface RunArgs {
  planPath: string | null;
  storeDir: string;
  pubkeyPath: string | null;
}

function parseRunArgs(argv: readonly string[]): RunArgs | string {
  let planPath: string | null = null;
  let storeDir = '.arniko/engagements';
  let pubkeyPath: string | null = null;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--plan' || arg === '--store' || arg === '--pubkey') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('-')) {
        return `${arg} needs a value`;
      }
      if (arg === '--plan') planPath = value;
      else if (arg === '--store') storeDir = value;
      else pubkeyPath = value;
      index += 1;
    } else {
      return `Unknown option for engage run: ${arg}`;
    }
  }
  if (planPath === null) return '--plan is required';
  return { planPath, storeDir, pubkeyPath };
}

async function handleEngageRun(argv: readonly string[]): Promise<number> {
  const parsed = parseRunArgs(argv.slice(1));
  if (typeof parsed === 'string') {
    console.error(`${parsed}\n${ENGAGE_USAGE}`);
    return 1;
  }
  if (parsed.planPath === null) {
    console.error(`--plan is required\n${ENGAGE_USAGE}`);
    return 1;
  }

  let planText: string;
  try {
    planText = readFileSync(parsed.planPath, 'utf8');
  } catch (error) {
    console.error(
      `Could not read plan ${parsed.planPath}: ${error instanceof Error ? error.message : String(error)}`,
    );
    return 1;
  }

  let plan: { id: string; mandate: Mandate; steps: PlanStep[] };
  try {
    plan = parsePlanJson(planText);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(message.startsWith('mandate cannot be verified') ? message : `Invalid plan: ${message}`);
    return 1;
  }

  let resolveKey: PublicKeyResolver = () => null;
  if (parsed.pubkeyPath !== null) {
    let pem: string;
    try {
      pem = readFileSync(parsed.pubkeyPath, 'utf8');
    } catch (error) {
      console.error(
        `Could not read public key ${parsed.pubkeyPath}: ${error instanceof Error ? error.message : String(error)}`,
      );
      return 1;
    }
    const keyId = plan.mandate.authorisedBy.keyId;
    resolveKey = (requested) => (requested === keyId ? pem : null);
  }

  const verification = verifyMandate(plan.mandate, { resolveKey });
  if (!verification.valid) {
    console.error('mandate cannot be verified');
    return 1;
  }

  const engagementPlan: EngagementPlan = {
    version: 1,
    id: plan.id,
    mandate: plan.mandate,
    steps: plan.steps,
  };
  const rateCounter = createInMemoryRateCounter();
  const scopePredicate = (request: ScopeRequest): ScopeVerdict =>
    inScope(request, plan.mandate, { resolveKey, rateCounter });
  const collector = createHttpCollector();
  const options: RunEngagementOptions & { resolveKey: PublicKeyResolver } = {
    storeDir: parsed.storeDir,
    inScope: scopePredicate,
    collector,
    timing: createTimingSampler(collector),
    resolveKey,
  };

  let result;
  try {
    result = await runEngagement(engagementPlan, options);
  } catch (error) {
    console.error(`Engagement run failed: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }

  for (const step of result.engagement.steps) {
    console.log(`${step.id} ${step.outcome?.kind ?? 'unfinished'}`);
  }
  console.log(`engagement ${result.engagement.id} state=${result.engagement.state}`);

  const receiptSteps: ReceiptStepInput[] = result.engagement.steps.map((step) => ({
    stepId: step.id,
    outcome: step.outcome?.kind ?? 'unfinished',
  }));
  const receipt = buildEngagementReceipt({
    mandateDigest: result.engagement.mandateDigest,
    steps: receiptSteps,
  });
  const head = receipt[receipt.length - 1]?.hash ?? '';
  console.log(`receipt head ${head}`);

  return result.engagement.state === 'complete' ? ENGAGE_EXIT.complete : ENGAGE_EXIT.failedOrPartial;
}

interface ReportArgs {
  storeDir: string | null;
  engagementId: string | null;
}

function parseReportArgs(argv: readonly string[]): ReportArgs | string {
  let storeDir: string | null = null;
  let engagementId: string | null = null;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--store' || arg === '--id') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('-')) {
        return `${arg} needs a value`;
      }
      if (arg === '--store') storeDir = value;
      else engagementId = value;
      index += 1;
    } else {
      return `Unknown option for engage report: ${arg}`;
    }
  }
  if (storeDir === null) return '--store is required';
  if (engagementId === null) return '--id is required';
  return { storeDir, engagementId };
}

/**
 * The oracle reasons a stored engagement can carry, as a runtime set.
 *
 * The oracle contract is frozen and the vocabulary is a type-only union, so
 * the list is repeated here as a Record keyed by `OracleReason`: if the union
 * gains or loses a member this object stops compiling, which is the drift
 * check. A stored reason outside the set is not a reason the product knows.
 */
const ORACLE_REASONS: Record<OracleReason, true> = {
  'baseline-missing': true,
  'no-discriminating-difference': true,
  'callback-not-received': true,
  'timing-below-threshold': true,
  'second-identity-unavailable': true,
  'request-blocked-by-scope': true,
  'step-errored': true,
  'step-timed-out': true,
  'pack-without-oracle': true,
};

/**
 * The stored engagement keeps outcomes and checkpoints, not evidence bytes.
 * Rebuild a report record from what is on disk without inventing evidence: a
 * stored proved/not-proved outcome has no retained evidence, so it is surfaced
 * as inconclusive with the stored outcome named in the detail.
 */
function recordFromStoredStep(step: EngagementStep): StepRecord {
  const outcome = step.outcome;
  if (outcome === undefined) {
    return {
      stepId: step.id,
      class: step.class,
      result: {
        outcome: 'inconclusive',
        reason: 'step-errored',
        detail: 'unfinished: no outcome recorded',
      },
      evidence: null,
    };
  }
  switch (outcome.kind) {
    case 'inconclusive': {
      // The stored reason is a plain string (a hand-edited or older store can
      // hold anything), so it is checked against the closed vocabulary before
      // it reaches the typed report. An unknown reason is reported as
      // step-errored with the stored text kept, never passed through.
      const separator = outcome.reason.indexOf(': ');
      const stored = separator >= 0 ? outcome.reason.slice(0, separator) : outcome.reason;
      const known = Object.hasOwn(ORACLE_REASONS, stored);
      const reason = known ? (stored as OracleReason) : 'step-errored';
      const detail = known
        ? separator >= 0
          ? outcome.reason.slice(separator + 2)
          : outcome.reason
        : outcome.reason;
      return {
        stepId: step.id,
        class: step.class,
        result: { outcome: 'inconclusive', reason, detail },
        evidence: null,
      };
    }
    case 'proved':
    case 'not-proved':
      return {
        stepId: step.id,
        class: step.class,
        result: {
          outcome: 'inconclusive',
          reason: 'pack-without-oracle',
          detail: `stored outcome ${outcome.kind} (${outcome.findingId}); evidence is not kept in the engagement store`,
        },
        evidence: null,
      };
    case 'skipped':
      return {
        stepId: step.id,
        class: step.class,
        result: {
          outcome: 'inconclusive',
          reason: 'pack-without-oracle',
          detail: `skipped: ${outcome.reason}`,
        },
        evidence: null,
      };
    case 'blocked':
      return {
        stepId: step.id,
        class: step.class,
        result: {
          outcome: 'inconclusive',
          reason: 'request-blocked-by-scope',
          detail: outcome.reason,
        },
        evidence: null,
      };
    case 'errored':
      return {
        stepId: step.id,
        class: step.class,
        result: {
          outcome: 'inconclusive',
          reason: 'step-errored',
          detail: outcome.reason,
        },
        evidence: null,
      };
  }
}

async function handleEngageReport(argv: readonly string[]): Promise<number> {
  const parsed = parseReportArgs(argv.slice(1));
  if (typeof parsed === 'string') {
    console.error(`${parsed}\n${ENGAGE_USAGE}`);
    return 1;
  }
  if (parsed.storeDir === null || parsed.engagementId === null) {
    console.error(`--store and --id are required\n${ENGAGE_USAGE}`);
    return 1;
  }

  let engagement;
  try {
    engagement = readEngagement(parsed.storeDir, parsed.engagementId);
  } catch (error) {
    console.error(
      `Could not read engagement ${parsed.engagementId}: ${error instanceof Error ? error.message : String(error)}`,
    );
    return 1;
  }
  if (engagement === null) {
    console.error(`No engagement ${parsed.engagementId} in ${parsed.storeDir}`);
    return 1;
  }

  const receiptSteps: ReceiptStepInput[] = engagement.steps.map((step) => ({
    stepId: step.id,
    outcome: step.outcome?.kind ?? 'unfinished',
  }));
  const receipts = buildEngagementReceipt({
    mandateDigest: engagement.mandateDigest,
    steps: receiptSteps,
  });
  const records: StepRecord[] = engagement.steps.map(recordFromStoredStep);
  const report = renderEngagementReport({
    engagementId: engagement.id,
    mandateDigest: engagement.mandateDigest,
    records,
    receipts,
  });
  console.log(report.text);
  return 0;
}

const ATTACK_USAGE =
  'Usage: arniko attack --class <id> --dry-run\n' +
  '  --class <id>     the attack class (or pack id) to list probes for\n' +
  '  --dry-run        print the probes that would be sent; sends nothing\n' +
  '  (no other mode is supported: attack fails closed without --dry-run)';

/** `arniko engage <demo|--help>`. */
export async function handleEngageCommand(argv: readonly string[]): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(ENGAGE_USAGE);
    return 0;
  }
  const subcommand = argv.find((arg) => !arg.startsWith('-')) ?? null;
  if (subcommand === null) {
    console.error(ENGAGE_USAGE);
    return 1;
  }
  if (subcommand === 'run') {
    return handleEngageRun(argv);
  }
  if (subcommand === 'report') {
    return handleEngageReport(argv);
  }
  if (subcommand !== 'demo') {
    console.error(`Unknown engage subcommand: ${subcommand}\n${ENGAGE_USAGE}`);
    return 1;
  }
  // `--offline` is the only mode the demo has; unknown flags are refused
  // rather than silently ignored.
  for (const arg of argv) {
    if (arg.startsWith('-') && arg !== '--offline' && arg !== '--help' && arg !== '-h') {
      console.error(`Unknown option for engage demo: ${arg}\n${ENGAGE_USAGE}`);
      return 1;
    }
  }
  const { exitCode } = await runOfflineDemo({ quiet: false });
  return exitCode;
}

/** `arniko attack --class <id> --dry-run`. Lists probes; sends no requests. */
export async function handleAttackCommand(argv: readonly string[]): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) {
    console.log(ATTACK_USAGE);
    return 0;
  }

  let classId: string | null = null;
  let dryRun = false;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--class') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('-')) {
        console.error(`--class needs a value\n${ATTACK_USAGE}`);
        return 1;
      }
      classId = value;
      index += 1;
    } else if (arg === '--dry-run') {
      dryRun = true;
    } else {
      console.error(`Unknown option for attack: ${arg}\n${ATTACK_USAGE}`);
      return 1;
    }
  }

  if (!dryRun) {
    console.error('only --dry-run is supported');
    return 1;
  }
  if (classId === null) {
    console.error(`--class is required\n${ATTACK_USAGE}`);
    return 1;
  }

  let packs: DastPack[];
  try {
    packs = shippedDastPacks();
  } catch (error) {
    const message = error instanceof DastPackError ? error.message : error instanceof Error ? error.message : String(error);
    console.error(`Could not load DAST packs: ${message}`);
    return 1;
  }

  const pack = packs.find((candidate) => candidate.class === classId || candidate.id === classId);
  if (!pack) {
    const known = packs.map((candidate) => candidate.class).join(', ');
    console.error(`Unknown attack class: ${classId}. Known classes: ${known}`);
    return 1;
  }

  console.log(`dry-run: ${pack.id} (class ${pack.class}); ${pack.probes.length} probe(s), 0 requests sent`);
  for (const probe of pack.probes) {
    console.log(
      `  probe ${probe.id} | class=${probe.class} | oracle=${probe.oracle} | ${probe.request.method} ${probe.request.path}`,
    );
  }
  return 0;
}
