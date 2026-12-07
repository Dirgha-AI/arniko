#!/usr/bin/env node
// @ts-nocheck

import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'fs';
import { dirname, isAbsolute, resolve, relative, join } from 'path';
import { homedir } from 'os';
import { ScanOrchestrator } from './orchestrator.js';
import { scanners } from './scanners/index.js';
import { RULES_ENV } from './scanners/opengrep.js';
import { planRuleSources, rulePackCitations } from './scanners/ruleSources.js';
import { packIdentity } from './secrets/pack.js';
import { classifySource, scrubUrl } from './secrets/git.js';
import { checkedNothing } from './cliOutcome.js';
import { buildInventory, CYCLONEDX_SPEC_VERSION, renderCycloneDx, renderSpdx } from './compliance/sbom/index.js';
import { IAC_FRAMEWORKS, scanInfrastructure, type IacFramework, type IacScanResult } from './iac/index.js';
import { SarifExporter } from './exporters/sarif.js';
import { verifyFinding, type ReachabilityProbe } from './verify/index.js';
import { proveLine, proveScanFindings } from './verify/prove.js';
import { estimateCost, type CostPreview } from './cost/estimate.js';
import { handleGraphCommand } from './graph/cli.js';
import { handleBenchmarkCommand } from './benchmark/cli.js';
import { handleLoopCommand } from './loop/cli.js';
import { handleFeedsCommand } from './cliFeeds.js';
import { handlePoolCommand } from './pool/cli.js';
import { scanDependencies } from './dependencies/scan.js';
import { updateAdvisoryDatabase } from './dependencies/database/update.js';
import { ECOSYSTEMS } from './dependencies/ecosystems.js';
import { handleBankingCommand } from './knowledge/banking-cli.js';
import { renderMcpScanReport, scanMcpTarget, serializePinDocument } from './mcp-scan/index.js';
import { handleEnergyCommand } from './knowledge/cli.js';
import { GRAPH_INDEX_ENV } from './graph/index-location.js';
import { GRAPH_ENV, openScanGraph, type GraphReachabilityProvider } from './graph/scan.js';
import { analysisCoverage } from './graph/coverage.js';
import { releaseVersion } from './version/release.js';
import { normaliseScan } from './contract/normalise.js';
import { parseBaseline, serializeBaseline, writeBaseline } from './contract/baseline.js';
import { applySuppressions } from './contract/suppress.js';
import { readVexDocument } from './vex/consume.js';
import { EmptyVexError, serializeVexDocument, vexFromContract } from './vex/emit.js';
import { evaluateScanGate, GateUsageError, parseFailOnSpec } from './gates.js';
import {
  FORMATS,
  FORMAT_NAMES,
  formatNamesInUse,
  renderReport,
  resolveFormat,
  type OutputFormat,
} from './exporters/registry.js';
import { loadRuleSet } from './detectors/ruleEngine.js';
import { runCi, parseFailOn } from './ci/index.js';
import { CiUsageError, type FailOnRule } from './ci/types.js';
import { GitError, isGitRepository, stagedCommit } from './ci/git.js';
import { describePolicy, preCommitPolicy } from './ci/precommit.js';
import { SHELLS, completionScript } from './cli/completion.js';
import { scanTree } from './ci/scan.js';
import { resolveTreeSource } from './ci/tree.js';
import { renderCiComment, fileCoverage, scannerCoverage } from './ci/comment.js';
import { renderCiSummary } from './ci/summary.js';
import { ciSarif } from './ci/sarif.js';
import { SarifExporter } from './exporters/sarif.js';
import { JudgementProtocol } from './judge/protocol.js';
import { SecurityShield } from './middleware/arnikoMiddleware.js';
import { stages } from './performance/stages.js';
import { warmContractValidator } from './contract/validate.js';
import { sarifFromContract } from './contract/sarif.js';
import { renderTable, headline, coverageLine, ruleSetsLine } from './contract/present.js';
import type { ContractDocument } from './contract/types.js';

// What `arniko scan` runs with no --tools and no --all. `arniko cost` prices the
// same set, so the preview describes the run a user would actually start.
/** The two formats `arniko sbom` writes. They share `--format` with the scan. */
const SBOM_FORMATS = ['cyclonedx-json', 'spdx-json'] as const;
type SbomFormat = (typeof SBOM_FORMATS)[number];

const DEFAULT_SCAN_TOOLS = ['opengrep', 'arniko-secrets', 'trufflehog', 'trivy', 'arniko-iac', 'indirect-injection', 'agentic-security'];

/**
 * The rule packs this run applies, with the version each declares.
 *
 * Printed on every scan, including one that finds nothing: the pack is what a
 * reader has to be able to cite, and a clean run is exactly when they need to
 * know which rules said so. Two families are named separately because they
 * reach the run differently — the SAST packs go to the engine as config paths,
 * and the credential pack runs in this process.
 */
function formatRulePacks(tools: string[]): string {
  const citations: Array<{ id: string; version: string; file: string }> = [];
  if (tools.includes('opengrep')) {
    citations.push(...rulePackCitations(planRuleSources({})));
  }
  if (tools.includes('arniko-secrets')) {
    const identity = packIdentity();
    citations.push({ id: identity.id, version: identity.version, file: identity.path });
  }
  if (citations.length === 0) {
    return `${COLORS.dim}Rules: no rule set ran, so no finding can cite one.${COLORS.reset}`;
  }
  const packs = citations.map((citation) => `${citation.id} ${citation.version}`).join(`${COLORS.dim} · ${COLORS.reset}`);
  const unversioned = citations.filter((citation) => citation.version === 'unversioned');
  const warning =
    unversioned.length > 0
      ? `\n${COLORS.high}${unversioned.map((citation) => citation.file).join(', ')} declare no version, so a finding from them cannot be cited.${COLORS.reset}`
      : '';
  return `${COLORS.bold}Rules${COLORS.reset}  ${packs}${warning}`;
}

/** The post-scan policy rules file, shared with the orchestrator's own reader. */
const POLICY_RULES_ENV = 'ARNIKO_POLICY_RULES';

/**
 * What `arniko scan --image` runs when no `--tools` is given.
 *
 * Trivy is the only adapter that reads a container image; the rest of the
 * default set walks a source tree, and pointing them at an image reference
 * would have them skip, or worse, look at whatever directory happens to be
 * named the same. They still run when named explicitly.
 */
const IMAGE_SCAN_TOOLS = ['trivy'];

/**
 * What `--all` means, in one place, so `scan` and `cost` cannot disagree about
 * it: every registered scanner except the ones whose licence needs a condition
 * only the operator can confirm. Naming one of those with `--tools` adds it, so
 * the hint the CLI prints is a command that works.
 */
function allScannableTools(extra: string[] = []): { tools: string[]; optIn: string[] } {
  const registered = Object.keys(scanners || {});
  const optIn = registered.filter((tool) => scanners[tool]?.licence.optIn);
  const tools = registered.filter((tool) => !scanners[tool]?.licence.optIn);
  return { tools: [...new Set([...tools, ...extra])], optIn: optIn.filter((tool) => !extra.includes(tool)) };
}

// Type definitions
interface ParsedArgs {
  command: string | null;
  tools: string[];
  target: string;
  /** Whether --target was given, which decides whether --image is a conflict. */
  targetGiven: boolean;
  /**
   * The container image reference from --image, and whether the flag was given
   * at all. The second exists so `--image ""` or `--image --tools` is a refusal:
   * a flag that was typed and then quietly ignored is how a run scans the wrong
   * thing while its caller believes otherwise.
   */
  image: string | null;
  imageGiven: boolean;
  /**
   * A scan format, one of the two SBOM formats `arniko sbom` writes, or `md` for
   * the compliance report. One field serves the subcommands because `--format`
   * is one flag; each command refuses a name it does not write.
   */
  format: OutputFormat | SbomFormat | 'md';
  framework: string | null;
  /** Framework keys for `compliance`; empty means every framework in the table. */
  frameworks: string[];
  output: string | null;
  outputGiven: boolean;
  /**
   * Whether --format was typed. `compliance` writes Markdown by default and must
   * tell "not asked" from "asked for the table", which the default value alone
   * cannot say.
   */
  formatGiven: boolean;
  all: boolean;
  check: string | null;
  findings: string | null;
  metrics: boolean;
  finding: string | null;
  cwe: string | null;
  graphState: string | null;
  graphReason: string | null;
  tokenPrice: number | null;
  diff: string | null;
  port: number;
  /** `true`/`false` when --graph or --no-graph was given, null to use the default. */
  graph: boolean | null;
  /**
   * Skip the analysis whose cost is time rather than correctness.
   *
   * Today that is interprocedural taint: it finds values that cross a call,
   * which is most of what real request handling looks like, and it costs a
   * couple of seconds on a small tree.
   */
  fast: boolean;
  /** Ask each provider whether a detected credential is live. */
  validateSecrets: boolean;
  /** Read the target's git history, not only the files it holds now. */
  history: boolean;
  /** An explicit directory for the graph index. */
  graphIndex: string | null;
  /** `--baseline`: a file of accepted findings. For `mcp-scan`, the pin file. */
  baseline: string | null;
  /** `--pin`: where `mcp-scan` writes its snapshot pin document. */
  pin: string | null;
  /** `--write-baseline`: where this run's findings become a baseline. */
  writeBaseline: string | null;
  /** `--baseline-reason`: recorded on every entry `--write-baseline` writes. */
  baselineReason: string | null;
  /** `--vex`: documents whose statements may refute findings. Repeatable. */
  vex: string[];
  /** `--vex-product`: the PURL a VEX statement must name to apply. */
  vexProduct: string | null;
  /** `--emit-vex`: where to write an OpenVEX document for this run. */
  emitVex: string | null;
  /** `--fail-on-new`: any finding no exclusion covers fails the run. */
  failOnNew: boolean;
  /** `--no-inline`: ignore `arniko:ignore` comments. */
  noInline: boolean;
  /** Flag problems found while parsing. A usage error exits 2 before any scan runs. */
  errors: string[];
  base: string | null;
  head: string | null;
  /** Every `--fail-on` value, in the order they were given. */
  failOn: string[];
  scope: 'diff' | 'head';
  /** `--only-introduced`: the comment shows what the change introduced and nothing else. */
  onlyIntroduced: boolean;
  sarif: string | null;
  summary: string | null;
  policy: string | null;
  /** `arniko verify <bundle> --public-key <file>`: the key that must have signed. */
  publicKey: string | null;
  /** `arniko verify <bundle> --json`: the bundle verdict as a machine document. */
  json: boolean;
  version: boolean;
  help: boolean;
  /**
   * Flags this parser did not recognise, as written.
   *
   * A flag a command does not know must not be dropped: `--targt ./src` is one
   * keystroke from `--target ./src`, and the run that follows silently scans
   * something else and reports success. Nothing is decided about them here — a
   * command that parses its own arguments owns its vocabulary — the caller
   * refuses them before any work starts.
   */
  unknownFlags: string[];
  /**
   * The first argument after the command that is not a flag.
   *
   * `completion` reads it as the shell name, and `verify` reads it as the bundle
   * path when no `--finding` was given. It is kept out of `command` so a stray
   * word after a command is not mistaken for one.
   */
  positional: string | null;
}

interface ScanFinding {
  severity: 'critical' | 'high' | 'medium' | 'low';
  tool: string;
  title: string;
  file: string;
  line?: number;
  message?: string;
  ruleId?: string;
  description?: string;
  cwe?: string;
  category?: string;
}

interface ScannerReport {
  tool: string;
  status: 'completed' | 'skipped' | 'failed';
  durationMs: number;
  findings: number;
  reason?: string;
  /** What the adapter examined, for targets where that is a question. */
  accounting?: Record<string, unknown>;
}

/**
 * The container accounting `src/scanners/trivy.ts` attaches to its report.
 *
 * Only an image scan produces one. It is what a reader needs to tell "this image
 * was checked and is clean" from "this image had nothing that could be checked",
 * which is why it is printed before the findings rather than after them.
 */
interface ImageAccounting {
  reference: string | null;
  digest: string | null;
  architecture: string | null;
  os: { family: string; name: string; eosl: boolean } | null;
  layers: { reported: number; digests: string[] } | null;
  packages: {
    os: number;
    language: number;
    matched: number | null;
    state: 'complete' | 'not_applicable' | 'unknown';
    reason?: string;
  };
  database: {
    state: 'fresh' | 'stale' | 'unknown';
    path: string;
    version: number | null;
    updatedAt: string | null;
    nextUpdate: string | null;
    ageDays: number | null;
    reason?: string;
  };
  notInspected: string[];
}

interface ScanState {
  status: 'idle' | 'running' | 'completed' | 'failed';
  findings: ScanFinding[];
  progress: number;
  error?: string;
  scanners?: ScannerReport[];
  /**
   * Findings a policy rule suppressed, with the rule that excluded each. They are
   * not dropped from the document: an exclusion the operator wrote is a recorded
   * `not_applicable`, and a finding that vanishes cannot be audited.
   */
  suppressed?: Array<{ finding: ScanFinding; ruleId: string }>;
  /**
   * The scan's decomposed risk. The contract document is the judgement view and
   * carries none of it, so the CLI prints the class its findings were given from
   * here rather than from the document.
   */
  risk?: {
    score: number;
    level: string;
    sla?: string;
    bySla?: Record<string, number>;
  };
  /** What the policy rules did, so the document can record a filtered scan. */
  policy?: Array<{ ruleId: string; action: 'suppress' | 'escalate'; matched: number }>;
}

// ANSI colour codes, emitted only on a terminal. A piped table, a captured
// log and a `NO_COLOR` environment all get plain text: escape bytes in a
// file a pipeline reads are noise, and a reader who set NO_COLOR has said
// so already. One predicate serves every writer in this module, so stdout
// (table) and stderr (machine-format progress) cannot disagree. The codes
// themselves stay local constants: a colour library would earn nothing for
// six sequences, and the dependency set stays curated (POLICY.md).
const COLOR_ENABLED =
  !('NO_COLOR' in process.env) && process.env.TERM !== 'dumb' && process.stdout.isTTY === true;
const COLORS = COLOR_ENABLED
  ? {
      critical: '\x1b[31m', // Red
      high: '\x1b[33m',     // Yellow
      medium: '\x1b[34m',   // Blue
      low: '\x1b[90m',      // Gray
      reset: '\x1b[0m',
      bold: '\x1b[1m',
      dim: '\x1b[2m'
    }
  : { critical: '', high: '', medium: '', low: '', reset: '', bold: '', dim: '' };

// Parse CLI arguments manually
function parseArgs(): ParsedArgs {
  const args = process.argv.slice(2);
  const result: ParsedArgs = {
    command: null,
    tools: [],
    target: '.',
    targetGiven: false,
    image: null,
    imageGiven: false,
    format: 'table',
    framework: null,
    output: null,
    outputGiven: false,
    formatGiven: false,
    all: false,
    check: null,
    findings: null,
    frameworks: [],
    metrics: false,
    finding: null,
    cwe: null,
    graphState: null,
    graphReason: null,
    tokenPrice: null,
    diff: null,
    port: 3010,
    graph: null,
    graphIndex: null,
    prove: false,
    proveLimit: 5,
    fast: false,
    validateSecrets: false,
    history: false,
    proveTimeoutMs: 60_000,
    baseline: null,
    pin: null,
    writeBaseline: null,
    baselineReason: null,
    vex: [],
    vexProduct: null,
    emitVex: null,
    failOnNew: false,
    noInline: false,
    errors: [],
    base: null,
    head: null,
    failOn: [],
    scope: 'diff',
    onlyIntroduced: false,
    sarif: null,
    summary: null,
    policy: null,
    publicKey: null,
    json: false,
    positional: null,
    version: false,
    help: false,
    unknownFlags: []
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const nextArg = args[i + 1];

    switch (arg) {
      case '--version':
      case '-v':
        result.version = true;
        break;
      case '--help':
      case '-h':
        result.help = true;
        break;
      case '--tools':
        if (nextArg) {
          result.tools = nextArg.split(',').map(t => t.trim());
          i++;
        }
        break;
      case '--target':
        if (nextArg) {
          result.target = nextArg;
          result.targetGiven = true;
          i++;
        }
        break;
      case '--image':
        // An empty value is not a target: `--image --tools trivy` must not
        // swallow the next flag and scan an image called "--tools". Whether a
        // reference arrived is recorded, so the refusal happens in one place.
        result.imageGiven = true;
        if (nextArg && nextArg.trim().length > 0 && !nextArg.startsWith('-')) {
          result.image = nextArg;
          i++;
        }
        break;
      case '--finding':
        if (nextArg) {
          result.finding = nextArg;
          i++;
        }
        break;
      case '--cwe':
        if (nextArg) {
          result.cwe = nextArg;
          i++;
        }
        break;
      // These two belong to `verify <bundle>`. On any other command they stay
      // unknown flags, so `arniko scan --json` is still a usage error rather
      // than a flag the scan silently drops.
      case '--public-key':
        if (result.command === 'verify' && nextArg && !nextArg.startsWith('-')) {
          result.publicKey = nextArg;
          i++;
        } else {
          result.unknownFlags.push(arg);
        }
        break;
      case '--json':
        if (result.command === 'verify') result.json = true;
        else result.unknownFlags.push(arg);
        break;
      case '--graph-state':
        if (nextArg) {
          result.graphState = nextArg;
          i++;
        }
        break;
      case '--graph-reason':
        if (nextArg) {
          result.graphReason = nextArg;
          i++;
        }
        break;
      case '--format': {
        // An unknown name is an error, not a silent fall back to the table: a
        // pipeline that asked for JUnit and got a table cannot parse its own
        // report, and the run looks fine until somebody reads it.
        result.formatGiven = true;
        const resolved = nextArg ? resolveFormat(nextArg) : null;
        if (nextArg === 'md') {
          // `arniko compliance` writes Markdown; no scan or SBOM format is one.
          result.format = 'md';
        } else if (SBOM_FORMATS.includes(nextArg as SbomFormat)) {
          result.format = nextArg as SbomFormat;
        } else if (!resolved) {
          result.errors.push(
            `--format ${nextArg ?? ''} is not a format Arniko writes; use one of ${formatNamesInUse()}, md, cyclonedx-json or spdx-json`,
          );
        } else {
          result.format = resolved;
        }
        if (nextArg) i++;
        break;
      }
      case '--frameworks':
        if (nextArg && !nextArg.startsWith('-')) {
          result.frameworks = nextArg
            .split(',')
            .map((name) => name.trim())
            .filter(Boolean);
          i++;
        } else {
          result.errors.push('--frameworks needs a comma-separated list, e.g. nis2,iec62443');
        }
        break;
      case '--baseline':
        if (nextArg && !nextArg.startsWith('-')) {
          result.baseline = nextArg;
          i++;
        } else {
          result.errors.push('--baseline needs a file path');
        }
        break;
      case '--pin':
        if (nextArg && !nextArg.startsWith('-')) {
          result.pin = nextArg;
          i++;
        } else {
          result.errors.push('--pin needs a file path');
        }
        break;
      case '--write-baseline':
        if (nextArg && !nextArg.startsWith('-')) {
          result.writeBaseline = nextArg;
          i++;
        } else {
          result.errors.push('--write-baseline needs a file path');
        }
        break;
      case '--baseline-reason':
        if (nextArg) {
          result.baselineReason = nextArg;
          i++;
        } else {
          result.errors.push('--baseline-reason needs the sentence that explains the acceptance');
        }
        break;
      case '--vex':
        if (nextArg && !nextArg.startsWith('-')) {
          result.vex.push(nextArg);
          i++;
        } else {
          result.errors.push('--vex needs a VEX document path');
        }
        break;
      case '--vex-product':
        if (nextArg) {
          result.vexProduct = nextArg;
          i++;
        } else {
          result.errors.push('--vex-product needs a PURL');
        }
        break;
      case '--emit-vex':
        if (nextArg && !nextArg.startsWith('-')) {
          result.emitVex = nextArg;
          i++;
        } else {
          result.errors.push('--emit-vex needs a file path');
        }
        break;
      case '--fail-on-new':
        result.failOnNew = true;
        break;
      case '--no-inline':
        result.noInline = true;
        break;
      case '--output':
      case '-o':
        result.outputGiven = true;
        if (nextArg && !nextArg.startsWith('-')) {
          result.output = nextArg;
          i++;
        }
        break;
      case '--all':
        result.all = true;
        break;
      case '--framework':
        if (nextArg && (IAC_FRAMEWORKS as readonly string[]).includes(nextArg)) {
          result.framework = nextArg;
          i++;
        }
        break;
      case '--check':
        if (nextArg) {
          result.check = nextArg;
          i++;
        }
        break;
      case '--findings':
        if (nextArg) {
          result.findings = nextArg;
          i++;
        }
        break;
      case '--metrics':
        result.metrics = true;
        break;
      case '--graph':
        result.graph = true;
        break;
      case '--no-graph':
        result.graph = false;
        break;
      case '--fast':
        result.fast = true;
        break;
      case '--validate-secrets':
        result.validateSecrets = true;
        break;
      case '--history':
        result.history = true;
        break;
      case '--prove':
        result.prove = true;
        break;
      case '--prove-limit':
        if (nextArg && !nextArg.startsWith('-')) {
          const limit = parseInt(nextArg, 10);
          result.proveLimit = Number.isFinite(limit) && limit >= 0 ? limit : 5;
          i++;
        }
        break;
      case '--prove-timeout':
        if (nextArg && !nextArg.startsWith('-')) {
          const seconds = Number(nextArg);
          result.proveTimeoutMs = Number.isFinite(seconds) && seconds > 0 ? Math.round(seconds * 1000) : 60_000;
          i++;
        }
        break;
      case '--graph-index':
        if (nextArg && !nextArg.startsWith('-')) {
          result.graphIndex = nextArg;
          i++;
        }
        break;
      case '--token-price':
        if (nextArg) {
          const price = parseFloat(nextArg);
          result.tokenPrice = Number.isFinite(price) && price >= 0 ? price : null;
          i++;
        }
        break;
      case '--diff':
        // Optional revision: `--diff` alone previews the working tree against
        // HEAD, `--diff origin/main` previews a pull request against its base.
        result.diff = nextArg && !nextArg.startsWith('-') ? (i++, nextArg) : 'HEAD';
        break;
      case '--base':
        if (nextArg && !nextArg.startsWith('-')) {
          result.base = nextArg;
          i++;
        }
        break;
      case '--head':
        if (nextArg && !nextArg.startsWith('-')) {
          result.head = nextArg;
          i++;
        }
        break;
      case '--fail-on':
        // A flag typed with no value is a mistake, not a request for a default. A
        // pipeline whose shell variable was empty would otherwise gate on whatever
        // the default happened to be and call the scan clean.
        if (nextArg && !nextArg.startsWith('-')) {
          result.failOn.push(nextArg);
          i++;
        } else {
          result.errors.push('--fail-on needs a value: a severity, none, or <state>:<severity>');
        }
        break;
      case '--shell':
        if (nextArg && !nextArg.startsWith('-')) {
          result.positional = nextArg;
          i++;
        }
        break;
      case '--scope':
        if (nextArg === 'diff' || nextArg === 'head') {
          result.scope = nextArg;
          i++;
        }
        break;
      case '--only-introduced':
        result.onlyIntroduced = true;
        break;
      case '--sarif':
        if (nextArg && !nextArg.startsWith('-')) {
          result.sarif = nextArg;
          i++;
        }
        break;
      case '--summary':
        if (nextArg && !nextArg.startsWith('-')) {
          result.summary = nextArg;
          i++;
        }
        break;
      case '--policy':
        if (nextArg && !nextArg.startsWith('-')) {
          result.policy = nextArg;
          i++;
        }
        break;
      case '--port':
      case '-p':
        if (nextArg) {
          result.port = parseInt(nextArg, 10) || 3010;
          i++;
        }
        break;
      case '--':
        // End of options: a standard separator, not a mistyped flag. Nothing
        // after it is read as a flag, and this parser takes no positional
        // arguments beyond the command it has already read.
        i = args.length;
        break;
      default:
        if (arg.startsWith('-') && arg !== '-') {
          result.unknownFlags.push(arg);
        } else if (!result.command) {
          result.command = arg;
        } else if (result.positional === null) {
          result.positional = arg;
        }
        break;
    }
  }

  if (result.writeBaseline && !result.baselineReason) {
    result.errors.push('--write-baseline needs --baseline-reason: an acceptance has a reason or it is not one');
  }
  if (result.failOnNew && !result.baseline) {
    result.errors.push('--fail-on-new needs --baseline: a finding is new relative to something');
  }
  if (result.command === 'scan' && result.failOn.length > 0) {
    try {
      parseFailOnSpec(result.failOn.join(','));
    } catch (error) {
      if (error instanceof GateUsageError) result.errors.push(error.message);
      else throw error;
    }
  }

  return result;
}

// The version comes from the package's own manifest through one reader shared
// with `/health`, the SARIF driver and the generated CI templates. It is never
// read from the working directory: a globally installed CLI runs inside the
// user's project, where package.json is theirs.
function packageVersion(): string {
  return releaseVersion();
}

function showVersion(): void {
  console.log(packageVersion());
}

// Per-command sections of the top-level help, as constants so `showHelp` and
// the scoped `<verb> --help` text share one source and cannot drift apart.
// `showHelp` interpolates them in the order they originally appeared inline,
// which keeps the top-level `--help` output byte-identical. The sections for
// iac, mcp, lsp, completion and pre-commit were never in the top-level text
// (no OPTIONS block existed for them), so they serve scoped help only.

const HELP_SCAN_OPTIONS = `
${COLORS.bold}SCAN OPTIONS:${COLORS.reset}
  --tools <list>         Comma-separated scanner names (opengrep,bearer,betterleaks,...)
  --target <path>        Target directory to scan (default: .)
  --image <ref>          Scan a container image instead of a directory, e.g.
                         alpine:3.19 or myregistry/app@sha256:... Trivy is the
                         default and the only tool that reads an image; the run
                         reports the digest the reference resolved to.
  --format <type>        Output format (default: table): ${FORMAT_NAMES.join(', ')}.
                         'arniko sbom' adds cyclonedx-json (default) and spdx-json
  --output, -o <file>    Write output to file instead of stdout
  --sarif <file>         Also write the run as SARIF 2.1.0 to this file, from
                         the same contract the report above was rendered from.
                         'arniko ci --sarif' writes SARIF for the head scan
  --all                  Run every registered scanner except the ones whose
                         licence needs a condition you confirm (codeql); name
                         those with --tools
`;

const HELP_SUPPRESSION_AND_THE_GATE = `
${COLORS.bold}SUPPRESSION AND THE GATE:${COLORS.reset}
  --baseline <file>      Read accepted findings from a baseline. Every exclusion
                         keeps its reason and is named in the coverage line
  --write-baseline <f>   Write this run's findings to a baseline file. Requires
                         --baseline-reason, because an acceptance needs a reason
  --baseline-reason <t>  The reason recorded on every entry --write-baseline writes
  --vex <file>           Read a VEX document (OpenVEX, CycloneDX, or an Arniko
                         attestation) and exclude the findings it refutes. Repeatable
  --vex-product <purl>   The PURL a VEX statement must name to apply to this target
  --emit-vex <file>      Write an OpenVEX document for this run, from the six states
  --no-inline            Ignore 'arniko:ignore -- reason' comments in the source
  --fail-on <spec>       Fail on a finding at or above a severity that no exclusion
                         covers: critical, high, medium, low, info or none
                         (default: critical). Also takes <state>:<severity> pairs,
                         as 'arniko ci' does: reachable:critical,exploitable:high
  --fail-on-new          Fail on any finding no exclusion covers, whatever its
                         severity. Needs --baseline
  --graph                Analyse reachability with the code graph (default: on
                         when an index can be built)
  --no-graph             Report scanner output only; nothing is called unreachable
  --fast                 Skip interprocedural taint: faster, and a value that
                         crosses a call is no longer followed
  --validate-secrets     Ask each credential's provider whether it is live. Off
                         by default: this is the only step that sends a value off
                         the machine, and it goes to the provider's fixed
                         endpoint, in a header, with no redirect followed
  --history              Read the target's git history as well as its files, so
                         a credential that was committed and then deleted is
                         still found. A target that is a git URL is cloned and
                         read at that commit history. History is off by default
                         because it costs a walk over every blob the repository
                         has ever held
  --prove                Run an executed check for findings whose value path the
                         graph proved, so a proven one carries 'exploitable'
                         instead of 'reachable'. Off by default: a scan reports,
                         it does not execute the code it was pointed at
  --prove-limit <n>      Attempt at most n proofs (default 5)
  --prove-timeout <s>    Wall-clock limit per proof run (default 60)
  --graph-index <dir>    Where the graph index lives. A scan otherwise uses an
                         index that 'graph build' already wrote in the target,
                         failing that a per-target directory under the user
                         cache, so a scan never writes inside the scanned tree.
                         ${GRAPH_INDEX_ENV} does the same from the environment
                         ${GRAPH_ENV}=0/off is the same as --no-graph for every scan
`;

const HELP_COST_OPTIONS = `
${COLORS.bold}COST OPTIONS:${COLORS.reset}
  --target <path>        Directory to measure (default: .)
  --diff [rev]           Price only the files changed against rev (default: HEAD)
  --tools <list>         Scanners the preview should price (default: the scan default set)
  --all                  Price every registered scanner except the ones
                         whose licence needs a condition you confirm (codeql)
  --token-price <usd>    USD per million model tokens, when a provider price is known
  --format <type>        Output format: json, table (default: table)
`;

const HELP_SBOM_OPTIONS = `
${COLORS.bold}SBOM OPTIONS:${COLORS.reset}
  --target <path>        Project directory holding pnpm-lock.yaml (default: .)
  --output, -o <path>    Write the document to a file or directory (default: bom.cdx.json)
                         Without this flag the document goes to stdout
`;

const HELP_COMPLIANCE_OPTIONS = `
${COLORS.bold}COMPLIANCE OPTIONS:${COLORS.reset}
  --findings <file>      A contract document from \`arniko scan --format json\`
  --frameworks <list>    Frameworks to report: soc2,iso27001,pci-dss,nis2,iec62443,nist800-53
                         (default: all six)
  --format <type>        Output format: md, json (default: md)
  --output, -o <file>    Write the document to a file instead of stdout
`;

const HELP_CONTEXT_OPTIONS = `
${COLORS.bold}CONTEXT OPTIONS:${COLORS.reset}
  --target <path>        Directory holding the deployment manifests (default: .)
  --format <type>        Output format: table, json (default: table)
  --output, -o <file>    Write output to file instead of stdout
  --findings <file>      Scan results (JSON) to give an exposure factor to each finding
`;

const HELP_SHIELD_OPTIONS = `
${COLORS.bold}SHIELD OPTIONS:${COLORS.reset}
  --check <prompt>       Check user prompt for security issues
  --metrics              Show shield metrics and statistics
`;

const HELP_VERIFY_OPTIONS = `
${COLORS.bold}VERIFY OPTIONS:${COLORS.reset}
  <bundle.zip>           With no --finding: verify an export bundle offline
  --public-key <file>    The Ed25519 key the bundle's signature must verify under
  --json                 Print the bundle verdict as JSON
  --finding <file:line>  The finding to verify, relative to the project root
  --cwe <id>             CWE with a template: CWE-89, CWE-78, CWE-22, CWE-95
  --graph-state <state>  The graph's answer for this finding; 'unreachable' refuses to verify
  --graph-reason <text>  The graph's sentence for that state, carried into the record
  Exit code: 0 proven or valid-and-signed, 1 not-reproducible or does not verify,
             2 inconclusive or usage, 3 intact but unsigned
`;

const HELP_CI_OPTIONS = `
${COLORS.bold}CI OPTIONS:${COLORS.reset}
  --base <ref|dir>       What the change starts from: a commit, tag or branch
                         (e.g. origin/main), or a directory to compare as a tree
  --head <ref|dir>       What is under test: a ref, or a directory
  --target <path>        Directory of the git repository refs resolve in
                         (default: .)
  --only-introduced      Show only what the change introduced: new findings with
                         base evidence, and states it made worse. Findings whose
                         base run never read them are shown as not proven, never
                         as introduced. Nothing is dropped: the counts, the
                         summary and the SARIF carry every finding
  --fail-on <policy>     states that fail the build, comma separated, each with
                         an optional severity floor: 'exploitable:critical,
                         reachable:critical'. A bare state means any severity.
                         'none' turns the gate off and the run reports only.
                         Default: reachable:critical
  --scope <diff|head>    Judge the diff (default) or every finding at head
  --policy <file>        Post-scan rules. When the file lives in the repository
                         each side reads its own commit's copy, so a rule this
                         branch adds is a visible change in policy. A rule that
                         suppresses a finding keeps it as not-applicable rather
                         than deleting it, so it can never look like a fix.
                         Default: ${POLICY_RULES_ENV} when set
  --sarif <file>         Write SARIF for the head scan (code scanning input)
  --summary <file>       Write the machine-readable summary (${COLORS.bold}arniko.ci/2${COLORS.reset})
  --output, -o <file>    Write the pull request comment to a file (default: stdout)
  --tools <list>         Scanners to run (default: the scan default set)
  --all                  Every scanner except the ones whose licence needs
                         confirmation (see scan --all)
  --graph / --no-graph   Reachability analysis, as for scan
`;

const HELP_CI_EXIT_CODES = `
${COLORS.bold}CI EXIT CODES:${COLORS.reset}
  0  no finding in scope matched the fail policy, or the policy was 'none' and
     nothing was asked to judge (the summary says not_gated)
  1  the fail policy matched a finding
  2  the command could not run: bad arguments, no git, a scan that threw
  3  it ran and the answer is not trustworthy: the head scan did not finish, no
     scanner completed, nothing the change touched was read, the two trees differ
     and nothing readable was read on both sides, a scanner that completed against
     the base stopped at head, the head run could not repeat an analysis the base
     run performed, or a finding left the head scan with nothing showing it was
     fixed
`;

const HELP_BENCHMARK_OPTIONS = `
${COLORS.bold}BENCHMARK OPTIONS:${COLORS.reset}
  --corpus <dir>         Corpus root (default: benchmark/corpus)
  --rules <dir>          Opengrep rule pack (default: <corpus>/../rules)
  --output <file>        Write the results JSON
  --report <file>        Write the markdown report
  --baseline <file>      Exit 1 if a case that file's run caught is now missed
  --only <list>          Only these categories, comma-separated
  --jobs <n>             Trees scanned at once (default: 2)
  --no-graph             Score scanner output alone
`;

const HELP_DASHBOARD_OPTIONS = `
${COLORS.bold}DASHBOARD OPTIONS:${COLORS.reset}
  --port, -p <number>    Port for dashboard server (default: 3010)
`;

const HELP_RULES_OPTIONS = `
${COLORS.bold}RULES OPTIONS:${COLORS.reset}
  arniko rules test [path] [--format table|json] [--engine <path>] [--timeout <s>]
                         Runs every rule in every pack under <path> against its
                         own fixtures. A pack is a YAML ruleset declaring
                         '# pack: <id>' and '# version: <x.y.z>'; each rule needs
                         <fixtures>/<rule>/{vulnerable,safe,negative}/.
                         Exit code: 0 all rules pass, 1 a rule or pack failed,
                         2 nothing was measured (no pack, no engine)
`;

const HELP_MCP_SCAN_OPTIONS = `
${COLORS.bold}MCP-SCAN OPTIONS:${COLORS.reset}
  arniko mcp-scan <target> [--baseline <pins.json>] [--pin <out.json>]
                          [--format table|json|sarif]
                          Offline, zero-egress: reads .mcp.json/mcp.json,
                          SKILL.md files and tools/list snapshots. It never
                          connects to or executes a server from the target.
  --baseline <pins.json>  Approved SHA-256 snapshot pins to compare against;
                          drift, additions and removals are W003 findings
  --pin <out.json>        Write the current snapshot pins to this file, for
                          a later scan to compare against
  --format <type>         table (default), json or sarif
  Exit code: 0 no findings in the analysed subset, 1 findings present,
             2 nothing was scanned or the pin baseline could not be read

`;

const HELP_GRAPH_OPTIONS = `
${COLORS.bold}GRAPH OPTIONS:${COLORS.reset}
  arniko graph build    [--target <dir>] [--db <path>] [--full]
  arniko graph trace    --finding <file:line> [--cwe CWE-78] [--db <path>]
  arniko graph classify --findings <scan.json> [--out <file>] [--db <path>]
`;

const HELP_ENERGY_OPTIONS = `
${COLORS.bold}ENERGY OPTIONS:${COLORS.reset}
  arniko energy annotate --scan <scan.json|-> [--graph <dir>] [--target <dir>] [--out <file>]
  arniko energy records  [--graph <dir>] [--format table|json]
                         The graph is data (one JSON record per repository, CC0-1.0),
                         shipped with the package: 121 records, read with no setup.
                         --graph reads another directory, ARNIKO_ENERGY_GRAPH reads one
                         from the environment, and both win over the shipped copy.
                         A repository it does not hold is reported as unrecognised.
`;

const HELP_BANKING_OPTIONS = `
${COLORS.bold}BANKING OPTIONS:${COLORS.reset}
  arniko banking annotate --scan <scan.json|-> [--graph <dir>] [--target <dir>] [--out <file>]
  arniko banking records  [--graph <dir>] [--format table|json]
                         The graph is data (one JSON record per repository, CC0-1.0),
                         shipped with the package: 114 records, read with no setup.
                         --graph reads another directory, ARNIKO_BANKING_GRAPH reads one
                         from the environment, and both win over the shipped copy.
`;

const HELP_IAC_OPTIONS = `
${COLORS.bold}IAC OPTIONS:${COLORS.reset}
  --target <path>        Directory to scan (default: .)
  --framework <id>       One framework only: ${IAC_FRAMEWORKS.join(', ')}
  --format <type>        Output format: table (default), json
  --output, -o <file>    Write output to file instead of stdout
  Exit code: 0 no check failed, 1 a check failed, 2 nothing was analysed
             or the check pack could not be loaded
`;

const HELP_MCP_OPTIONS = `
${COLORS.bold}MCP OPTIONS:${COLORS.reset}
  (none)                 Takes no options: it serves Arniko's tools over MCP
                         on stdin/stdout, protocol messages on stdout only
`;

const HELP_LSP_OPTIONS = `
${COLORS.bold}LSP OPTIONS:${COLORS.reset}
  (none)                 Takes no options: it serves findings as editor
                         diagnostics over LSP on stdin/stdout
`;

const HELP_COMPLETION_OPTIONS = `
${COLORS.bold}COMPLETION OPTIONS:${COLORS.reset}
  <shell>                bash, zsh or fish (also: --shell <shell>)
                         bash  source <(arniko completion bash)
                         zsh   arniko completion zsh > "\${fpath[1]}/_arniko"
                         fish  arniko completion fish > ~/.config/fish/completions/arniko.fish
  Exit code: 0 the script was printed, 1 no shell was named, 2 unknown shell
`;

const HELP_PRECOMMIT_OPTIONS = `
${COLORS.bold}PRE-COMMIT OPTIONS:${COLORS.reset}
  --target <path>        Directory of the git repository (default: .)
  --fail-on <policy>     Gate the staged index against HEAD. A bare severity
                         blocks a new finding at that severity in any state but
                         not_applicable; 'none' turns the gate off. Default: high
  --only-introduced      Show only what the staged index introduced
  --scope <diff|head>    Judge the diff (default) or every staged finding
  --policy <file>        Post-scan rules, as for ci
  --sarif <file>         Write SARIF for the staged scan
  --summary <file>       Write the machine-readable summary (${COLORS.bold}arniko.ci/2${COLORS.reset})
  --output, -o <file>    Write the pull request comment to a file (default: stdout)
  --tools <list>         Scanners to run (default: the scan default set)
  --all                  Every scanner except the ones whose licence needs
                         confirmation (see scan --all)
  --graph / --no-graph   Reachability analysis, as for scan
                         Exit codes are the ci gate's, below.
`;

// Show help text
function showHelp(): void {
  console.log(`
${COLORS.bold}@dirgha/arniko${COLORS.reset} - Security scanning CLI

${COLORS.bold}USAGE:${COLORS.reset}
  arniko <command> [options]

${COLORS.bold}COMMANDS:${COLORS.reset}
  scan      Run security scanners against target
  cost      Preview a scan's CPU time and model tokens before it runs
  sbom      Write an SBOM (CycloneDX 1.5 or SPDX 2.3) for every ecosystem the tree has a manifest for
  export    Write the shareable findings bundle for a completed scan document
  shield    Security shield operations (input validation/metrics)
  iac       Check Terraform, Terraform state, Kubernetes, Dockerfiles, CloudFormation, ARM templates, Azure and GCP exports, and IAM policies
  context   Measure how exposed each deployed service is, from manifests
  ci        Check a pull request: scan head and base, diff the findings, gate
  review    Review a change before a push: brief, verifier session and receipt
  install   Install skills, rules, permissions and an MCP entry into an agent harness
  skill     Scan a skill directory (SKILL.md plus its bundled scripts) and print a verdict (arniko skill scan --help)
  pre-commit  Gate the staged index against HEAD; the hook a commit runs
  completion  Print the bash, zsh or fish completion script
  deps      Offline package-vulnerability matching: 'deps update', then 'deps scan'
  mcp       Serve Arniko's tools over MCP on stdin/stdout (for agent harnesses)
  mcp-scan  Offline MCP/SKILL.md scan with pin drift (arniko mcp-scan --help)
  lsp       Serve findings as editor diagnostics over LSP on stdin/stdout
  verify    Run an executable check for one finding and print the proof record
  compliance Map a scan's findings to the controls six frameworks name
  dashboard Start web dashboard
  graph     Code graph: build it, then trace or classify findings against it
  benchmark Score the benchmark corpus: recall, precision, false negatives
  version-doctor  Report version drift across package.json, git, docs and the build
  doctor    Check Node, scanner binaries, rule source and advisory DB before a scan
  feeds     Refresh and inspect the KEV, EPSS and NVD snapshot the risk score reads
  pool      Publish, verify and query the public threat-intelligence pool
  loop      Compare two scan documents: state transitions, KPIs, proposed tasks
  energy    Annotate a scan with energy domain knowledge from the knowledge graph
  banking   Annotate a scan with banking domain knowledge from the knowledge graph
  check     Write, lint, test and run your own checks (arniko check --help)
  rules     Rule packs: run every rule against its fixtures

${COLORS.bold}OPTIONS:${COLORS.reset}
  --version, -v          Show version number
  --help, -h             Show this help message

${HELP_SCAN_OPTIONS}

${HELP_SUPPRESSION_AND_THE_GATE}

${HELP_COST_OPTIONS}

${HELP_SBOM_OPTIONS}

${HELP_COMPLIANCE_OPTIONS}

${HELP_CONTEXT_OPTIONS}

${HELP_SHIELD_OPTIONS}

${HELP_VERIFY_OPTIONS}

${HELP_MCP_SCAN_OPTIONS}

${HELP_CI_OPTIONS}

${HELP_CI_EXIT_CODES}
${HELP_BENCHMARK_OPTIONS}

${HELP_DASHBOARD_OPTIONS}

${HELP_RULES_OPTIONS}

${HELP_GRAPH_OPTIONS}

${HELP_ENERGY_OPTIONS}

${HELP_BANKING_OPTIONS}

${COLORS.bold}SCANNER ENVIRONMENT:${COLORS.reset}
  Default rule source  Arniko's own pack (rules/first-party): six classes for
                         JavaScript, TypeScript, Python and Java. On disk, so it
                         works with no network.
  ARNIKO_RULES_SOURCES   Registry sets to add, by id (semgrep-security-audit,
                         semgrep-secrets, ...). They are LGPL-2.1 plus Commons
                         Clause, so naming one is not enough on its own.
  ARNIKO_ACCEPT_RULE_TERMS
                         The ids whose terms you accept. A named set without
                         this does not run, and the scan says so.
  ${RULES_ENV}=<paths,...>  Your own rule files or directories, comma-separated,
                         as the only source instead of the default pack.
  TRIVY_CACHE_DIR        Where trivy's vulnerability database lives (default
                         ~/.cache/trivy). An air-gapped install warms it once
                         with: trivy image --download-db-only
                         then sets it here and TRIVY_SKIP_DB_UPDATE=true, so no
                         scan reaches the network.
  BETTERLEAKS_CONFIG     Betterleaks/Gitleaks TOML config for the secret scanner.
  bearer.yml             Bearer reads its own config from the target directory.

${COLORS.bold}EXAMPLES:${COLORS.reset}
  arniko scan --tools garak,opengrep --target ./src --format table
  arniko scan --tools opengrep,bearer --target . --no-graph  # two SAST engines
  arniko scan --all --target . --output results.json
  arniko scan --format junit --output junit.xml       # a CI that reads JUnit
  arniko scan --format csv --output findings.csv
  arniko scan --baseline accepted.json --fail-on-new  # only new findings fail
  arniko scan --write-baseline accepted.json --baseline-reason "legacy admin path"
  arniko scan --vex supplier.vex.json --emit-vex ours.vex.json
  arniko scan --image alpine:3.19 --tools trivy         # OS packages in an image
  arniko cost --target . --tools opengrep,betterleaks
  arniko cost --target . --diff origin/main       # what a pull-request scan costs
  arniko sbom > bom.cdx.json
  arniko sbom --format spdx-json --output bom.spdx.json   # SPDX 2.3 for a PHP or Ruby stack
  arniko context --target . --format json
  arniko sbom --target . --output sbom/
  arniko iac --target ./infra                          # Terraform, state, Kubernetes, Dockerfile, CloudFormation, ARM, Azure and GCP exports, IAM and RBAC policies
  arniko ci --base origin/main --head HEAD --fail-on exploitable:critical,reachable:critical
  arniko ci --base origin/main --head HEAD --sarif arniko.sarif --summary arniko-ci.json -o comment.md
  arniko ci --base origin/main --head HEAD --only-introduced   # what this change added
  arniko ci --base ./dist/v0.3.0 --head ./dist/v0.4.0         # two trees, no git needed
  arniko verify --finding src/users.ts:12 --cwe CWE-89
  arniko verify results.zip                         # recompute the bundle digest
  arniko verify results.zip --public-key signer.pem # and prove who signed it
  arniko shield --check "user input here"
  arniko mcp                                 # MCP server over stdio
  arniko mcp-scan . --baseline mcp-pins.json # offline MCP/SKILL.md scan with pin drift
  arniko dashboard --port 3010
  arniko operator --namespace security       # scan ArnikoScan resources on a schedule
  arniko graph build --target .                        # index call + value flow
  arniko graph trace --finding src/db.ts:42 --cwe CWE-89
  arniko graph classify --findings results.json --out annotated.json
  arniko benchmark --output benchmark/results.json --report docs/benchmark-report.md
  arniko rules test                                    # test the packs in this repo
  arniko rules test rules/python-web.yml --format json  # one pack, for a pipeline
`);
}

/**
 * Scoped help for the commands that read the shared argument parser, so they
 * cannot print their own help the way SELF_HELPING commands do: `arniko scan
 * --help` prints the command's purpose, usage line, its section(s) of the
 * top-level help and its example lines, and exits 0 without running the
 * command. Answered in main() at the same gate as SELF_HELPING, before
 * dispatch, so a server command such as `dashboard` or `mcp` never starts
 * on `--help`. The purpose and example strings are the COMMANDS and
 * EXAMPLES lines of the top-level help, kept identical to them.
 */
const SCOPED_HELP: Record<string, { purpose: string; usage: string; sections: string[]; examples?: string[] }> = {
  "scan": {
    purpose: "Run security scanners against target",
    usage: "arniko scan [options]",
    sections: [HELP_SCAN_OPTIONS, HELP_SUPPRESSION_AND_THE_GATE],
    examples: [
      "  arniko scan --tools garak,opengrep --target ./src --format table",
      "  arniko scan --tools opengrep,bearer --target . --no-graph  # two SAST engines",
      "  arniko scan --all --target . --output results.json",
      "  arniko scan --format junit --output junit.xml       # a CI that reads JUnit",
      "  arniko scan --format csv --output findings.csv",
      "  arniko scan --baseline accepted.json --fail-on-new  # only new findings fail",
      "  arniko scan --write-baseline accepted.json --baseline-reason \"legacy admin path\"",
      "  arniko scan --vex supplier.vex.json --emit-vex ours.vex.json",
      "  arniko scan --image alpine:3.19 --tools trivy         # OS packages in an image",
    ],
  },
  "cost": {
    purpose: "Preview a scan's CPU time and model tokens before it runs",
    usage: "arniko cost [options]",
    sections: [HELP_COST_OPTIONS],
    examples: [
      "  arniko cost --target . --tools opengrep,betterleaks",
      "  arniko cost --target . --diff origin/main       # what a pull-request scan costs",
    ],
  },
  "sbom": {
    purpose: "Write an SBOM (CycloneDX 1.5 or SPDX 2.3) for every ecosystem the tree has a manifest for",
    usage: "arniko sbom [options]",
    sections: [HELP_SBOM_OPTIONS],
    examples: [
      "  arniko sbom > bom.cdx.json",
      "  arniko sbom --format spdx-json --output bom.spdx.json   # SPDX 2.3 for a PHP or Ruby stack",
      "  arniko sbom --target . --output sbom/",
    ],
  },
  "shield": {
    purpose: "Security shield operations (input validation/metrics)",
    usage: "arniko shield --check <prompt>",
    sections: [HELP_SHIELD_OPTIONS],
    examples: [
      "  arniko shield --check \"user input here\"",
    ],
  },
  "iac": {
    purpose: "Check Terraform, Terraform state, Kubernetes, Dockerfiles, CloudFormation, ARM templates, Azure and GCP exports, and IAM policies",
    usage: "arniko iac [options]",
    sections: [HELP_IAC_OPTIONS],
    examples: [
      "  arniko iac --target ./infra                          # Terraform, state, Kubernetes, Dockerfile, CloudFormation, ARM, Azure and GCP exports, IAM and RBAC policies",
    ],
  },
  "context": {
    purpose: "Measure how exposed each deployed service is, from manifests",
    usage: "arniko context [options]",
    sections: [HELP_CONTEXT_OPTIONS],
    examples: [
      "  arniko context --target . --format json",
    ],
  },
  "ci": {
    purpose: "Check a pull request: scan head and base, diff the findings, gate",
    usage: "arniko ci --base <ref|dir> --head <ref|dir> [options]",
    sections: [HELP_CI_OPTIONS, HELP_CI_EXIT_CODES],
    examples: [
      "  arniko ci --base origin/main --head HEAD --fail-on exploitable:critical,reachable:critical",
      "  arniko ci --base origin/main --head HEAD --sarif arniko.sarif --summary arniko-ci.json -o comment.md",
      "  arniko ci --base origin/main --head HEAD --only-introduced   # what this change added",
      "  arniko ci --base ./dist/v0.3.0 --head ./dist/v0.4.0         # two trees, no git needed",
    ],
  },
  "compliance": {
    purpose: "Map a scan's findings to the controls six frameworks name",
    usage: "arniko compliance --findings <file> [options]",
    sections: [HELP_COMPLIANCE_OPTIONS],
  },
  "verify": {
    purpose: "Run an executable check for one finding and print the proof record",
    usage: "arniko verify --finding <file:line> [--cwe <id>] [options]",
    sections: [HELP_VERIFY_OPTIONS],
    examples: [
      "  arniko verify --finding src/users.ts:12 --cwe CWE-89",
    ],
  },
  "dashboard": {
    purpose: "Start web dashboard",
    usage: "arniko dashboard [options]",
    sections: [HELP_DASHBOARD_OPTIONS],
    examples: [
      "  arniko dashboard --port 3010",
    ],
  },
  "mcp": {
    purpose: "Serve Arniko's tools over MCP on stdin/stdout (for agent harnesses)",
    usage: "arniko mcp",
    sections: [HELP_MCP_OPTIONS],
    examples: [
      "  arniko mcp                                 # MCP server over stdio",
    ],
  },
  "lsp": {
    purpose: "Serve findings as editor diagnostics over LSP on stdin/stdout",
    usage: "arniko lsp",
    sections: [HELP_LSP_OPTIONS],
  },
  "completion": {
    purpose: "Print the bash, zsh or fish completion script",
    usage: "arniko completion <bash|zsh|fish>",
    sections: [HELP_COMPLETION_OPTIONS],
  },
  "pre-commit": {
    purpose: "Gate the staged index against HEAD; the hook a commit runs",
    usage: "arniko pre-commit [options]",
    sections: [HELP_PRECOMMIT_OPTIONS, HELP_CI_EXIT_CODES],
  },
  "rules": {
    purpose: "Rule packs: run every rule against its fixtures",
    usage: "arniko rules test [path] [options]",
    sections: [HELP_RULES_OPTIONS],
    examples: [
      "  arniko rules test                                    # test the packs in this repo",
      "  arniko rules test rules/python-web.yml --format json  # one pack, for a pipeline",
    ],
  },
  "energy": {
    purpose: "Annotate a scan with energy domain knowledge from the knowledge graph",
    usage: "arniko energy <annotate|records> [options]",
    sections: [HELP_ENERGY_OPTIONS],
  },
  "banking": {
    purpose: "Annotate a scan with banking domain knowledge from the knowledge graph",
    usage: "arniko banking <annotate|records> [options]",
    sections: [HELP_BANKING_OPTIONS],
  },
};

function showScopedHelp(command: string): void {
  const scoped = SCOPED_HELP[command];
  if (!scoped) return;
  const parts = [
    `arniko ${command} — ${scoped.purpose}`,
    '',
    `${COLORS.bold}USAGE:${COLORS.reset}`,
    `  ${scoped.usage}`,
    '',
    scoped.sections.join('\n\n'),
  ];
  if (scoped.examples && scoped.examples.length > 0) {
    parts.push('', `${COLORS.bold}EXAMPLES:${COLORS.reset}`, ...scoped.examples);
  }
  console.log(parts.join('\n'));
}

// The contract document for this run. Every output format is a projection of it,
// so the table, the JSON and the SARIF cannot disagree about a finding.
async function contractFor(
  state: ScanState,
  target: string,
  targetKind: 'path' | 'image',
  protocol: JudgementProtocol,
  graph: GraphReachabilityProvider | null,
  targetDigest?: string | null,
): Promise<ContractDocument> {
  return normaliseScan({
    scanId: state.scanId ?? 'cli',
    status: state.status === 'failed' ? 'failed' : 'completed',
    target,
    targetKind,
    ...(targetDigest ? { targetDigest } : {}),
    // A finding a policy rule suppressed is not dropped from the document: it
    // is `not_applicable`, excluded by the rule that names it, so the answer is
    // visible and re-derivable instead of absent.
    findings: [...(state.findings ?? []), ...suppressedFindings(state)],
    scanners: state.scanners ?? [],
    analysis: analysisCoverage(target, graph ? graph.describe() : null),
    startedAt: state.startedAt ?? null,
    completedAt: state.completedAt ?? null,
    durationMs: state.durationMs ?? null,
    error: state.error ?? null,
    engineVersion: packageVersion(),
    risk: state.risk ?? null,
    policy: state.policy ?? null,
  }, protocol);
}

/** Excluded findings, carrying the rule that excluded them into the contract. */
function suppressedFindings(state: ScanState): Array<ScanFinding & { exclusion: { kind: 'exclusion_rule'; ref: string } }> {
  return (state.suppressed ?? []).map((item) => ({
    ...item.finding,
    exclusion: { kind: 'exclusion_rule' as const, ref: item.ruleId },
  }));
}

/** `1 file`, `2 files`. */
function count(value: number, noun: string): string {
  return `${value} ${noun}${value === 1 ? '' : 's'}`;
}

/**
 * What the graph did, in one line on stderr.
 *
 * A reader has to be able to tell "the graph found no route" from "the graph did
 * not run", so the refusal or the idle case is named rather than left as a
 * silence, and the counts it did produce are the counts in the document.
 */
/**
 * The scan's risk, in one line: the aggregate, the worst class, and how many
 * findings sit in each class.
 *
 * The contract document reports judgement states — reachable, unreachable,
 * present — and deliberately carries no risk model. The class a finding was given
 * is part of the result, so the CLI prints it here instead of letting the table
 * be the only thing a reader sees.
 */
function riskLine(risk: ScanState['risk']): string | null {
  if (!risk || risk.level === 'none') return null;
  const worst = risk.sla ? `worst ${risk.sla}` : 'no class';
  const spread = Object.entries(risk.bySla ?? {})
    .filter(([, count]) => count > 0)
    .map(([cls, count]) => `${cls} ${count}`)
    .join(' · ');
  return `${COLORS.bold}Risk ${risk.score} ${risk.level}${COLORS.reset}${COLORS.dim} · ${worst}${
    spread ? ` · ${spread}` : ''
  }${COLORS.reset}`;
}

function graphSummary(
  graph: GraphReachabilityProvider | null,
  document: ContractDocument,
  offReason?: string | null,
): string {
  if (!graph) {
    const why = offReason ?? `${GRAPH_ENV}=0 or --no-graph`;
    return `${COLORS.dim}Graph: off (${why}). Every state is scanner output alone.${COLORS.reset}`;
  }
  const description = graph.describe();
  if (description.status === 'idle') {
    return `${COLORS.dim}Graph: not needed — no finding carried a file and line, so nothing was indexed.${COLORS.reset}`;
  }
  if (description.status === 'unavailable') {
    return `${COLORS.high}Graph: not run (${description.reason}). Findings are present, not called unreachable.${COLORS.reset}`;
  }
  const states = document.states;
  const analysed = states.reachable + states.unreachable + states.unknown;
  const mode = description.incremental ? `incremental, ${count(description.reparsed, 'file')} reparsed` : 'full';
  // Reachability that does not apply is not reachability that came up empty. A
  // finding with no file and line is counted here, apart from the analysed set,
  // so a reader can tell "the code said nothing about this" from "this is not
  // about code".
  const notLocated = document.coverage.notLocated;
  const inapplicable =
    notLocated > 0
      ? `; ${count(notLocated, 'finding')} carr${notLocated === 1 ? 'ies' : 'y'} no code location, so reachability does not apply to ${notLocated === 1 ? 'it' : 'them'}`
      : '';
  return `${COLORS.dim}Graph: ${count(description.files, 'file')}, ${count(description.entries, 'entry point')}, ${count(description.sinks, 'sink')}; indexed in ${description.indexMs}ms (${mode}); ${analysed} of ${count(document.findings.length, 'finding')} analysed, ${states.reachable} with a recorded path${inapplicable}.${COLORS.reset}`;
}

/**
 * The image accounting every image scanner reported, in report order.
 *
 * A scan can carry more than one; today only trivy reads images, and rendering
 * the list rather than one record means a second container adapter inherits the
 * presentation instead of silently losing its accounting.
 */
function imageAccounting(scanners: ScannerReport[]): ImageAccounting[] {
  const reported: ImageAccounting[] = [];
  for (const scanner of scanners) {
    const image = scanner.accounting?.['image'];
    if (image && typeof image === 'object') reported.push(image as ImageAccounting);
  }
  return reported;
}

/**
 * What the image scan covered, and what it could not.
 *
 * The digest is printed in full: it is the identity the result is reproducible
 * against, and an abbreviated digest is a different identifier. What was not
 * inspected is printed with the same weight as what was, because an image with
 * no detectable OS has no package database to match and a reader who is not told
 * that reads an empty table as a clean image.
 */
function imageLines(images: ImageAccounting[]): string {
  const lines: string[] = [];
  for (const image of images) {
    const identity = image.digest
      ? `${image.reference ?? 'image'} resolved to ${image.digest}`
      : `${image.reference ?? 'image'} (no digest reported, so the result names a tag only)`;
    const os = image.os
      ? `${image.os.family} ${image.os.name}${image.os.eosl ? ', end-of-support' : ''}`
      : 'no operating system detected';
    const arch = image.architecture ?? 'architecture not reported';
    const layers = image.layers
      ? `${count(image.layers.reported, 'layer')} listed`
      : 'layer list not reported';
    lines.push(`${COLORS.bold}Image:${COLORS.reset} ${identity}; ${os}; ${arch}; ${layers}`);

    const database = image.database;
    const built = database.updatedAt ?? 'unknown build time';
    const state =
      database.state === 'stale'
        ? `${COLORS.high}stale${COLORS.reset} (past ${database.nextUpdate ?? 'its next update'})`
        : database.state === 'unknown'
          ? `${COLORS.high}unknown${COLORS.reset} (${database.reason ?? 'no readable record'})`
          : `fresh (next update ${database.nextUpdate ?? 'not stated'})`;
    lines.push(
      `${COLORS.dim}Advisory database: trivy-db v${database.version ?? '?'}, built ${built}, ${state}, from ${database.path}${COLORS.reset}`,
    );
    // The package count trivy logged, not the number of result rows: a row is
    // written for an image with an empty package database too. When there is no
    // package axis at all, that is said in the same place, so a reader of a
    // clean table learns which axis it does not cover.
    if (image.packages.state === 'complete') {
      const matched = count(image.packages.matched ?? 0, 'package');
      lines.push(
        `${COLORS.dim}Packages: ${matched} matched (${count(image.packages.os, 'OS package row')}, ${count(image.packages.language, 'language dependency row')})${COLORS.reset}`,
      );
    } else {
      const label = image.packages.state === 'not_applicable' ? 'not applicable' : 'unknown';
      lines.push(
        `${COLORS.high}Packages: ${label}${COLORS.reset} — ${image.packages.reason ?? 'no reason reported'}`,
      );
    }
    for (const missing of image.notInspected) {
      lines.push(`${COLORS.high}Not inspected:${COLORS.reset} ${missing}`);
    }
  }
  return lines.join('\n');
}

// One line per scanner on stderr: what ran, how long, and why it did not.
function formatScannerStatus(scanners: ScannerReport[]): string {
  if (!scanners || scanners.length === 0) {
    return `${COLORS.dim}No scanners reported a status.${COLORS.reset}`;
  }
  const pad = (str: string, len: number) => str.padEnd(len, ' ');
  const toolWidth = Math.max('SCANNER'.length, ...scanners.map(s => s.tool.length));
  const statusWidth = 'completed'.length;

  let out = `${COLORS.bold}${pad('SCANNER', toolWidth)} | ${pad('STATUS', statusWidth)} | DURATION | FINDINGS${COLORS.reset}\n`;
  out += `${'-'.repeat(toolWidth)}-+-${'-'.repeat(statusWidth)}-+-${'-'.repeat(8)}-+-${'-'.repeat(8)}\n`;

  for (const scanner of scanners) {
    const color =
      scanner.status === 'completed' ? COLORS.low :
      scanner.status === 'skipped' ? COLORS.dim : COLORS.critical;
    const duration = scanner.status === 'skipped' ? '-' : `${scanner.durationMs}ms`;
    let line = `${pad(scanner.tool, toolWidth)} | ${color}${pad(scanner.status, statusWidth)}${COLORS.reset} | ${pad(duration, 8)} | ${scanner.findings}`;
    if (scanner.reason) line += `\n  ${COLORS.dim}${scanner.reason}${COLORS.reset}`;
    out += `${line}\n`;
  }

  const skipped = scanners.filter(s => s.status === 'skipped');
  const failed = scanners.filter(s => s.status === 'failed');
  if (skipped.length > 0) {
    out += `${COLORS.dim}${skipped.length} scanner(s) skipped and did not check anything: ${skipped.map(s => s.tool).join(', ')}${COLORS.reset}\n`;
  }
  if (failed.length > 0) {
    out += `${COLORS.high}${failed.length} scanner(s) failed: ${failed.map(s => s.tool).join(', ')}${COLORS.reset}\n`;
  }
  return out;
}

// Read a source file for an `arniko:ignore` comment, or nothing when it cannot
// be read: an unreadable source file is not a suppression.
function readSourceFile(path: string): string | null {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return null;
  }
}

/**
 * The product a VEX document is about.
 *
 * An explicit `--vex-product` wins. Otherwise the target's own manifest names it,
 * which is what a supplier's VEX document would identify. A target with no
 * manifest is still a product, and its file IRI says exactly which artifact the
 * statements cover rather than inventing a package name for it.
 */
function projectProduct(target: string, explicit: string | null): { purl?: string; id?: string } {
  if (explicit) return { purl: explicit };
  try {
    const manifest = JSON.parse(readFileSync(join(target, 'package.json'), 'utf8')) as {
      name?: string;
      version?: string;
    };
    if (manifest.name) {
      const [scope, ...rest] = manifest.name.split('/');
      const name =
        manifest.name.startsWith('@') && rest.length > 0
          ? `%40${(scope ?? '').slice(1)}/${rest.join('/')}`
          : manifest.name;
      return { purl: `pkg:npm/${name}${manifest.version ? `@${manifest.version}` : ''}` };
    }
  } catch {
    // No manifest, or an unreadable one: the file IRI below still names the target.
  }
  return { id: `file://${target}` };
}

// Handle scan command
async function handleScan(args: ParsedArgs): Promise<number> {
  // Everything before this line is the cost of becoming able to scan at all:
  // node boot, then every adapter's module body, then argument parsing.
  stages.sinceStart('startup');
  // Every scan ends by building and validating a contract document, and
  // compiling its schema is about 90 ms of CPU per process. Start that now so
  // it overlaps the seconds the scanners spend running.
  warmContractValidator();
  // `--format` serves two subcommands and one vocabulary does not cover the
  // other. A scan asked for an SBOM format is a refusal naming the command that
  // writes one, because the alternative is a table under a name nobody read.
  const scanFormat = FORMATS[args.format as OutputFormat];
  if (!scanFormat) {
    const elsewhere =
      args.format === 'md'
        ? '`arniko compliance` writes Markdown'
        : `Run \`arniko sbom --format ${args.format}\``;
    console.error(
      `${COLORS.critical}Error: ${args.format} is not a scan format.${COLORS.reset} ${elsewhere}; a scan writes ${formatNamesInUse()}.`,
    );
    return 2;
  }
  // A machine format writes its document to stdout, so progress, the per-scanner
  // summary and the run's sentences go to stderr: a caller that redirects stdout
  // gets parseable output.
  const machineReadable = scanFormat.machineReadable;
  const log = machineReadable
    ? (...parts: unknown[]) => console.error(...parts)
    : (...parts: unknown[]) => console.log(...parts);
  const logLine = (text: string) =>
    machineReadable ? process.stderr.write(text) : process.stdout.write(text);

  // An image reference is not a path: it is passed through exactly as given,
  // because `resolve()` would turn `alpine:3.19` into `$PWD/alpine:3.19` and
  // trivy would be asked for an image that does not exist.
  //
  // A git URL is not a path for the same reason, and resolving one is worse than
  // useless: `https://host/team/repo.git` became `$PWD/https:/host/team/repo.git`,
  // so the scanner that reads a remote never saw a URL and the target failed as
  // a missing file.
  const image = args.image;
  const targetKind: 'path' | 'image' = image ? 'image' : 'path';
  const remote = !image && classifySource(args.target).kind === 'remote';
  const target = image ?? (remote ? args.target : resolve(args.target));
  // The target is printed and written into the document, and a remote URL can
  // carry a token in its userinfo. The scanner needs the real URL to clone.
  // Nothing that is reported does, so everything a person or a pipeline reads
  // gets the version with the credential removed.
  const reportedTarget = remote ? scrubUrl(target) : target;

  // Determine which tools to run
  let selectedTools = args.tools;
  if (args.all) {
    // Everything this deployment can run, except the scanners that need a
    // decision only the operator can take — CodeQL's terms depend on the
    // codebase's licence and on a GitHub Advanced Security plan Arniko cannot
    // see, so it runs only when named. Naming it with --tools adds it to --all,
    // and the exclusion is said out loud rather than left in the table.
    const { tools: all, optIn } = allScannableTools(args.tools);
    selectedTools = all;
    log(`${COLORS.dim}Running all ${selectedTools.length} scanners...${COLORS.reset}`);
    if (optIn.length > 0) {
      logLine(`${COLORS.dim}Not scanned by --all: ${optIn.join(', ')} (licence needs a condition you must confirm; name it with --tools, which adds it to --all)${COLORS.reset}\n`);
    }
  } else if (selectedTools.length === 0) {
    // The default set is what a repository scan opens with, and every member of
    // it but trivy reads files on disk. An image is one artefact read by one
    // tool, so that is the default; naming others with --tools still runs them,
    // and each says for itself whether it can read an image.
    selectedTools = image ? IMAGE_SCAN_TOOLS : DEFAULT_SCAN_TOOLS;
    if (image) {
      logLine(`${COLORS.dim}An image scan runs ${selectedTools.join(', ')}; name more with --tools.${COLORS.reset}\n`);
    }
  }

  // The code graph, when it is on, is the reachability provider behind every
  // finding's state and behind the reachability factor of its risk. Opening it
  // does no work: it indexes the first time a finding with a location asks a
  // question, and reuses the existing index from then on, so a scan that finds
  // nothing never pays for an analysis.
  //
  // It is off for an image: the graph indexes a source tree on this disk, and
  // there is no source tree here to index. Leaving it on would index whatever
  // directory the operator happens to be standing in and answer questions about
  // an image with evidence from unrelated code.
  const graphReason = image
    ? 'an image scan has no source tree here to index'
    : remote
      ? 'a remote target has no source tree here to index'
      : null;
  const graph = openScanGraph({
    target,
    indexRoot: args.graphIndex,
    mode: image || remote ? 'off' : args.graph === null ? 'auto' : args.graph ? 'on' : 'off',
  });

  // Initialize orchestrator
  const orchestrator = new ScanOrchestrator({
    tools: selectedTools,
    target,
    targetType: image ? 'container' : 'repository',
    concurrency: 3,
    // Per-scanner options reach the adapters here. Anything a scanner can be
    // told on the command line goes through this map, or it is a setting with
    // no way to set it.
    ...(args.fast || args.validateSecrets || args.history
      ? {
          scanners: {
            ...(args.fast ? { opengrep: { config: { interprocedural: false } } } : {}),
            ...(args.validateSecrets || args.history
              ? {
                  'arniko-secrets': {
                    enabled: true,
                    config: {
                      ...(args.validateSecrets ? { validation: true } : {}),
                      ...(args.history ? { history: true } : {}),
                    },
                  },
                }
              : {}),
          },
        }
      : {}),
    ...(graph ? { graph } : {}),
  });

  log(
    `${COLORS.bold}Starting scan of ${image ? `image ${image}` : reportedTarget} with ${selectedTools.length} tool(s)...${COLORS.reset}\n`,
  );


  // Start scan
  stages.begin('cli_wait_for_scan');
  orchestrator.start();

  // Poll at 10 ms, backing off to 150 ms. A scan that finishes in under a
  // second is common, and a fixed half-second interval made it pay up to that
  // again before anyone could see the result.
  let state: ScanState = orchestrator.getState();
  let pollMs = 10;
  while (state.status === 'running') {
    await new Promise(r => setTimeout(r, pollMs));
    pollMs = Math.min(pollMs * 2, 150);
    state = orchestrator.getState();

    // Show progress if available
    if (state.progress > 0) {
      logLine(`\r${COLORS.dim}Progress: ${state.progress}%${COLORS.reset}`);
    }
  }

  if (state.progress > 0) logLine('\n');

  const scannerReports = state.scanners || [];

  log(`\n${formatScannerStatus(scannerReports)}`);
  log(`${formatRulePacks(selectedTools)}\n`);

  // A run where no scanner completed checked nothing. It says so, names the
  // scanners that did not run, and prints no findings table: a table under a
  // scan that never happened is the false-clean report this path exists to
  // remove. A run that failed after its scanners ran did look at the target, so
  // its findings are reported with the error beside them. The exit code reports
  // the failure either way.
  const failed = state.status === 'failed';
  const nothingRan = checkedNothing(state);
  if (nothingRan) {
    log(`${COLORS.critical}Scan did not run: ${state.error}${COLORS.reset}\n`);
  } else if (failed) {
    log(`${COLORS.critical}Scan failed: ${state.error}${COLORS.reset}\n`);
  }

  // `--prove` is the only path that can produce `exploitable`, and it runs
  // payloads against the scanned tree, so it never happens without the request.
  // The proof ids attach to the findings themselves, which is what lets the
  // document state a proven finding as proven.
  if (args.prove && !nothingRan) {
    const proofs = await proveScanFindings(state.findings ?? [], {
      target,
      limit: args.proveLimit,
      timeoutMs: args.proveTimeoutMs,
      provider: graph,
    });
    log(`${proofs.proven > 0 ? COLORS.high : COLORS.dim}${proveLine(proofs)}${COLORS.reset}\n`);
  }

  // What the image adapter says it examined. Read before the document is built
  // because the digest it resolved the reference to is the scan's identity, and
  // a result that names only a tag cannot be reproduced.
  const images = imageAccounting(scannerReports);

  // One document, every format a projection of it. `normaliseScan` validates
  // it, so a shape a consumer could not parse fails here instead of at the far
  // end of a pipeline.
  stages.end('cli_wait_for_scan');
  const document = await stages.time('aggregation', () =>
    contractFor(
      state,
      reportedTarget,
      targetKind,
      new JudgementProtocol(graph ? { reachability: graph } : {}),
      graph,
      images[0]?.digest ?? null,
    )
  );
  if (images.length > 0) log(`${imageLines(images)}\n`);
  log(`${graphSummary(graph, document, graphReason)}\n`);
  // Printed even when nothing ran, because a source that was refused is the
  // reason a scan found nothing: the refusal belongs beside "Scan did not run",
  // not only in the JSON. Only for the table, which has no stderr stream of its
  // own to carry it later; the machine formats print it below, and printing it
  // in both put the line in a log twice per run.

  const rules = ruleSetsLine(document);
  if (nothingRan && rules && !machineReadable) log(`${rules}\n`);

  // The exclusions come after the document and before anything reads it, so no
  // surface can report a count that a baseline already reduced without saying so.
  // The product this run is about, computed once so `--emit-vex` writes the same
  // identifier `--vex` matches against: a document Arniko writes that Arniko then
  // refuses to read is a round trip that only works with an extra flag.
  const product = projectProduct(target, args.vexProduct);
  const productId = product.purl ?? product.id ?? null;

  let reported: ContractDocument;
  const vexDocuments: Array<{ path: string; reading: ReturnType<typeof readVexDocument> }> = [];
  try {
    const baselineFile = args.baseline
      ? {
          baseline: parseBaseline(readFileSync(resolve(args.baseline), 'utf8'), args.baseline),
          path: args.baseline,
        }
      : null;
    for (const path of args.vex) {
      vexDocuments.push({ path, reading: readVexDocument(readFileSync(resolve(path), 'utf8'), path) });
    }
    reported = applySuppressions(document, {
      baseline: baselineFile,
      inline: args.noInline ? null : { target, read: readSourceFile },
      vex: vexDocuments,
      product: productId,
    });
  } catch (error) {
    // A baseline or a VEX document the run cannot use is a configuration error:
    // exit 2, and do not report findings the file was meant to filter.
    console.error(`${COLORS.critical}${error instanceof Error ? error.message : String(error)}${COLORS.reset}`);
    return 2;
  }
  for (const vexDocument of vexDocuments) {
    for (const issue of vexDocument.reading.issues) {
      log(`${COLORS.dim}VEX ${vexDocument.path}: ${issue}${COLORS.reset}`);
    }
  }

  if (args.writeBaseline && args.baselineReason) {
    const written = writeBaseline(reported, {
      reason: args.baselineReason,
      target,
    });
    writeFileSync(resolve(args.writeBaseline), serializeBaseline(written));
    log(
      `${COLORS.dim}Baseline written to ${args.writeBaseline} with ${written.entries.length} ${
        written.entries.length === 1 ? 'entry' : 'entries'
      }, each carrying the reason given and today's date.${COLORS.reset}`,
    );
  }

  if (args.emitVex) {
    try {
      const vexDocument = vexFromContract(reported, { product });
      writeFileSync(resolve(args.emitVex), serializeVexDocument(vexDocument));
      log(
        `${COLORS.dim}VEX written to ${args.emitVex}: ${vexDocument.statements.length} ${
          vexDocument.statements.length === 1 ? 'statement' : 'statements'
        } covering ${reported.findings.length} findings.${COLORS.reset}`,
      );
    } catch (error) {
      if (!(error instanceof EmptyVexError)) throw error;
      log(`${COLORS.dim}VEX not written: ${(error as Error).message}${COLORS.reset}`);
    }
  }

  const gate = evaluateScanGate(
    reported,
    parseFailOnSpec(args.failOn.length > 0 ? args.failOn.join(',') : 'critical'),
    { failOnNew: args.failOnNew },
  );

  // A run that checked nothing has no findings to summarise: the failure above
  // and the coverage line below say what happened and why, and nothing is
  // claimed about findings.
  const risk = nothingRan ? null : riskLine(state.risk);
  if (machineReadable) {
    if (!nothingRan) log(`\n${COLORS.bold}${headline(document)}${COLORS.reset}\n`);
    log(`${coverageLine(document)}\n`);
    if (rules) log(`${rules}\n`);
    if (risk) log(`${risk}\n`);
  }

  stages.begin('output');
  const output =
    nothingRan && args.format === 'table'
      ? null
      : renderReport(reported, args.format, { toolVersion: packageVersion() }).body;

  // Write or print output
  if (output === null) {
    // Nothing to write: a run that checked nothing has no findings to report.
  } else if (args.output) {
    // The report goes to the file; the risk line stays on the console, because it
    // describes the run rather than the document a consumer will parse.
    writeFileSync(args.output, output);
    log(`Results written to ${args.output}`);
    // Machine formats already printed the line to stderr above; printing it
    // again here would say the same thing twice.
    if (risk && !machineReadable) log(risk);
  } else if (machineReadable) {
    // Synchronous write: process.exit() below would otherwise cut off a piped
    // write that has not flushed yet.
    writeFileSync(1, output);
  } else {
    process.stdout.write(output);
  }

  // `--sarif <file>` writes a second, code-scanning view of this same run. It is
  // projected from the reported contract, so it cannot disagree with the JSON,
  // table or any other format above. Without this, a flag that `arniko ci`
  // accepts would be silently dropped by `arniko scan` and a pipeline would
  // report success with no artifact at the path it asked for.
  if (args.sarif) {
    writeFileSync(
      args.sarif,
      SarifExporter.toJson(
        sarifFromContract(reported, { driverName: 'arniko', toolVersion: packageVersion() }),
      ),
    );
    log(`${COLORS.dim}SARIF written to ${args.sarif}${COLORS.reset}`);
  }
  stages.end('output');
  stages.print();

  // The gate sentence is the run's decision, on every format and every path. It
  // goes to stderr so a machine format's stdout stays one document. A run that
  // did not complete has no decision to report: saying "passed" beside an exit
  // code of 1 is the contradiction a reader would act on wrongly.
  const decision = failed
    ? 'Gate: not judged. The scan did not complete, so nothing was decided about its findings.'
    : gate.sentence;
  process.stderr.write(`${gate.tripped || failed ? COLORS.critical : COLORS.low}${decision}${COLORS.reset}\n`);

  if (failed) return 1;
  return gate.exitCode;
}

// Await a stream write so a large document is fully flushed before the process
// exits: process.exit() after a buffered write to a pipe truncates the output.
function writeAll(stream: NodeJS.WriteStream, text: string): Promise<void> {
  return new Promise((resolve, reject) => {
    stream.write(text, (error) => (error ? reject(error) : resolve()));
  });
}

// Resolve where the SBOM goes: null means stdout. A directory, or a path ending in
// a separator, gets the default file name; `-o` with no value means the default
// name in the cwd.
function resolveSbomDestination(args: ParsedArgs, defaultName: string): string | null {
  if (!args.outputGiven) return null;

  const requested = args.output ?? defaultName;
  const absolute = resolve(requested);

  let directory: string | null = /[\\/]$/.test(requested) ? absolute : null;
  if (!directory) {
    try {
      if (statSync(absolute).isDirectory()) directory = absolute;
    } catch {
      // Does not exist yet: treat it as the file to write.
    }
  }

  if (directory) {
    mkdirSync(directory, { recursive: true });
    return join(directory, defaultName);
  }
  return absolute;
}


// Handle cost command: predict time and tokens before anything runs.
async function handleCost(args: ParsedArgs): Promise<number> {
  const target = resolve(args.target);
  // The same definition of --all the scan uses, so the preview prices the run a
  // user would actually start and not one that skips a scanner at the last step —
  // and says the same thing about what it left out.
  const all = allScannableTools(args.tools);
  const tools = args.all ? all.tools : args.tools.length > 0 ? args.tools : DEFAULT_SCAN_TOOLS;
  if (args.all && all.optIn.length > 0) {
    // stdout carries the preview and nothing else, so a machine format hears
    // this on stderr like every other line.
    const notice = `Not priced by --all: ${all.optIn.join(', ')} (licence needs a condition you must confirm; name it with --tools, which adds it to --all)\n`;
    if (args.format === 'json') process.stderr.write(`${COLORS.dim}${notice}${COLORS.reset}`);
    else process.stdout.write(`${COLORS.dim}${notice}${COLORS.reset}`);
  }

  // The scan command runs scanners three at a time; the wall-clock figure is
  // only meaningful against the same concurrency.
  let preview: CostPreview;
  try {
    const { estimateCost } = await import('./cost/estimate.js');
    preview = estimateCost({
      target,
      tools,
      concurrency: 3,
      tokenPricePerMillion: args.tokenPrice,
      ...(args.diff ? { diff: args.diff } : {}),
    });
  } catch (error) {
    console.error(`${COLORS.high}${error instanceof Error ? error.message : String(error)}${COLORS.reset}`);
    return 1;
  }

  if (preview.files === 0) {
    console.error(`${COLORS.high}Nothing to measure at ${target}.${COLORS.reset}`);
    return 1;
  }

  if (args.format === 'json') {
    writeFileSync(1, `${JSON.stringify(preview, null, 2)}\n`);
    return 0;
  }

  await writeAll(process.stdout, formatCost(preview));
  return 0;
}

// Human text for a cost preview: the totals first, then where they came from.
function formatCost(preview: CostPreview): string {
  const pad = (value: string, length: number) => value.padEnd(length, ' ');
  const count = (value: number) => value.toLocaleString('en-US');
  const seconds = (low: number, high: number) => `${low.toFixed(1)}-${high.toFixed(1)}`;
  const tokens = (low: number, high: number) =>
    low === 0 && high === 0 ? '0' : `${count(low)}-${count(high)}`;
  const money = (value: number) => `$${value < 0.01 ? value.toFixed(4) : value.toFixed(2)}`;

  const toolWidth = Math.max('SCANNER'.length, ...preview.perTool.map((tool) => tool.tool.length));
  const basisWidth = Math.max('BASIS'.length, ...preview.perTool.map((tool) => tool.basis.length));

  let output = `${COLORS.bold}Cost preview for ${preview.target}${COLORS.reset}`;
  output += preview.mode === 'diff' ? ` (files changed against ${preview.diffRef})\n` : '\n';
  output += `  ${count(preview.files)} files, ${count(preview.lines)} lines; ${count(preview.sourceFiles)} source files (${count(preview.sourceLines)} lines) for syntax-aware scanners\n`;
  output += `  scanners (${preview.tools.length}): ${preview.tools.join(', ')}\n\n`;

  output += `${COLORS.bold}  ${pad('SCANNER', toolWidth)} | ${pad('CPU (s)', 14)} | ${pad('TOKENS', 16)} | BASIS${COLORS.reset}\n`;
  for (const tool of preview.perTool) {
    output += `  ${pad(tool.tool, toolWidth)} | ${pad(seconds(tool.cpuSeconds.low, tool.cpuSeconds.high), 14)} | ${pad(tokens(tool.modelTokens.low, tool.modelTokens.high), 16)} | ${tool.basis}\n`;
  }
  output += `  ${'-'.repeat(toolWidth)}-+-${'-'.repeat(14)}-+-${'-'.repeat(16)}-+-${'-'.repeat(basisWidth)}\n`;
  output += `  ${pad('total', toolWidth)} | ${pad(seconds(preview.cpuSeconds.low, preview.cpuSeconds.high), 14)} | ${pad(tokens(preview.modelTokens.low, preview.modelTokens.high), 16)} |\n\n`;

  output += `  ${COLORS.bold}wall clock${COLORS.reset} ${seconds(preview.wallSeconds.low, preview.wallSeconds.high)} seconds at concurrency 3\n`;
  if (preview.modelSpendUSD) {
    output += `  ${COLORS.bold}model spend${COLORS.reset} ${money(preview.modelSpendUSD.low)}-${money(preview.modelSpendUSD.high)} at the price you gave\n`;
  } else if (preview.modelTokens.high > 0) {
    output += `  ${COLORS.dim}model spend not priced: the provider's rate is not known (--token-price to add it)${COLORS.reset}\n`;
  }
  for (const assumption of preview.assumptions) {
    output += `  ${COLORS.dim}- ${assumption}${COLORS.reset}\n`;
  }
  output += `\n${COLORS.dim}A range, not a promise. Time the scan for the real number.${COLORS.reset}\n`;
  return output;
}

/**
 * `arniko sbom`: an SBOM for every ecosystem the tree has a manifest for.
 *
 * The document goes to the file or stdout and the accounting goes to stderr:
 * one line per file read, one per file that could not be read, and the packages
 * whose version the tree does not state. A tree with no manifest is an error
 * rather than an empty document, because an empty SBOM that validates is the
 * false-clean result this product exists not to produce.
 */
async function handleSbom(args: ParsedArgs): Promise<number> {
  const target = resolve(args.target);
  // `--format` is one flag for every command, so a name typed here that this
  // command does not write is a refusal rather than a CycloneDX document under
  // another name.
  if (args.format === 'md') {
    console.error(
      `${COLORS.critical}Error: md is not an SBOM format. This command writes cyclonedx-json or spdx-json; \`arniko compliance\` writes Markdown.${COLORS.reset}`,
    );
    return 2;
  }
  const format = args.format === 'spdx-json' || args.format === 'spdx' ? 'spdx-json' : 'cyclonedx-json';
  const timestamp = resolveSbomTimestamp(args);

  const inventory = await buildInventory({ root: target, timestamp, toolVersion: packageVersion() });
  if (inventory.sources.length === 0) {
    console.error(
      `${COLORS.critical}Error: no manifest or lockfile in ${target}.${COLORS.reset} An SBOM needs one: package.json with a lockfile, pyproject.toml or requirements.txt, go.mod, pom.xml, Cargo.lock, Gemfile.lock, composer.lock or packages.lock.json.`,
    );
    return 1;
  }

  const document =
    format === 'spdx-json'
      ? renderSpdx(inventory, { timestamp, toolVersion: packageVersion() })
      : renderCycloneDx(inventory, { timestamp, toolVersion: packageVersion() });
  const json = `${JSON.stringify(document, null, 2)}\n`;

  const destination = resolveSbomDestination(args, format === 'spdx-json' ? 'bom.spdx.json' : 'bom.cdx.json');
  if (destination) {
    writeFileSync(destination, json);
  } else {
    await writeAll(process.stdout, json);
  }

  const hashed = inventory.packages.filter((pkg) => pkg.hashes.length > 0).length;
  const licensed = inventory.packages.filter((pkg) => pkg.licences.length > 0).length;
  const lines = [
    `${COLORS.bold}${format === 'spdx-json' ? 'SPDX 2.3' : `CycloneDX ${CYCLONEDX_SPEC_VERSION}`} SBOM${COLORS.reset} ${inventory.root.name}@${inventory.root.version}: ` +
      `${inventory.packages.length} components, ${hashed} with a digest, ${licensed} with a stated licence` +
      (destination ? ` -> ${destination}` : ''),
    ...inventory.sources.map((source) =>
      source.status === 'read'
        ? `  ${COLORS.dim}${source.file} (${source.ecosystem}) ${source.packages} packages${COLORS.reset}`
        : `  ${COLORS.critical}${source.file} (${source.ecosystem}) could not be read: ${source.detail}${COLORS.reset}`,
    ),
    ...(inventory.unresolved.length > 0
      ? [
          `${COLORS.high}${inventory.unresolved.length} dependencies the tree does not pin, so they are not in the document:${COLORS.reset}`,
          ...inventory.unresolved.map(
            (entry) => `  ${COLORS.dim}${entry.ecosystem} ${entry.name}${entry.version ? `@${entry.version}` : ''} (${entry.source}): ${entry.detail}${COLORS.reset}`,
          ),
        ]
      : []),
    ...inventory.warnings.map((warning) => `${COLORS.dim}note: ${warning}${COLORS.reset}`),
  ];
  await writeAll(process.stderr, `${lines.join('\n')}\n`);

  // One unreadable source is enough. A corrupt Cargo.lock beside a valid
  // package-lock.json used to exit 0 with no mention of Cargo in the document,
  // which is the shape of a clean bill of materials for a tree nobody read.
  return inventory.sources.some((source) => source.status === 'unreadable') ? 1 : 0;
}

/**
 * The document's timestamp.
 *
 * SOURCE_DATE_EPOCH is the reproducible-builds convention, and it is what makes
 * two SBOMs of one tree byte-identical. `--timestamp` pins it by hand; without
 * either, the clock is read.
 */
function resolveSbomTimestamp(args: ParsedArgs): Date {
  if (args.timestamp) {
    const parsed = new Date(String(args.timestamp));
    if (Number.isNaN(parsed.getTime())) throw new Error(`--timestamp is not a date: ${args.timestamp}`);
    return parsed;
  }
  const epoch = process.env.SOURCE_DATE_EPOCH;
  if (epoch && /^\d+$/.test(epoch)) return new Date(Number(epoch) * 1000);
  return new Date();
}

/**
 * `arniko iac`: infrastructure-as-code checks over the tree.
 *
 * JSON is the contract's shape for a machine consumer; the table is for a
 * person. Both carry the accounting: each framework's file and resource count,
 * every file that could not be read, and every check that could not decide.
 * The exit code is 1 when a check failed and 2 when nothing could be analysed —
 * a scan that read no IaC file has not passed, and a scan whose files all failed
 * to parse has not run.
 */
async function handleIac(args: ParsedArgs): Promise<number> {
  const target = resolve(args.target);
  const framework = args.framework as IacFramework | undefined;

  let result: IacScanResult;
  try {
    result = scanInfrastructure({ target, ...(framework ? { framework } : {}) });
  } catch (error) {
    console.error(`${COLORS.critical}Error: the IaC check pack could not be loaded: ${error instanceof Error ? error.message : String(error)}${COLORS.reset}`);
    return 2;
  }

  if (args.format === 'json') {
    const document = {
      target,
      counts: result.counts,
      frameworks: summariseFrameworks(result),
      sources: result.graph.sources,
      unreadable: result.graph.unreadable,
      excluded: result.graph.excluded,
      results: result.results,
      // The questions this scan could not ask, with the call that would answer
      // each. They are in the document, not only on the console, because a
      // consumer that reads `results` alone would take an empty list for a clean
      // account.
      probes: result.probes,
      probesConsidered: result.probesConsidered,
    };
    const json = `${JSON.stringify(document, null, 2)}\n`;
    if (args.output) writeFileSync(args.output, json);
    else await writeAll(process.stdout, json);
  } else {
    const lines: string[] = [];
    lines.push(`${COLORS.bold}Infrastructure as code${COLORS.reset} ${target}`);
    for (const summary of summariseFrameworks(result)) {
      lines.push(
        `  ${COLORS.dim}${summary.framework.padEnd(15)} ${String(summary.files).padStart(3)} files ${String(summary.resources).padStart(4)} resources  ` +
          `${summary.failed} failed · ${summary.unknown} unknown · ${summary.passed} passed${COLORS.reset}`,
      );
    }
    lines.push('');
    for (const entry of result.results.filter((item) => item.status === 'failed')) {
      const where = entry.resource ? `${entry.resource.file}:${entry.resource.line}` : '';
      lines.push(`${COLORS.critical}${entry.status.toUpperCase().padEnd(7)}${COLORS.reset} ${entry.checkId}  ${entry.name}`);
      if (where) lines.push(`  ${COLORS.dim}${where}  ${entry.resource?.address ?? ''}${COLORS.reset}`);
      if (entry.reason) lines.push(`  ${COLORS.dim}${entry.reason}${COLORS.reset}`);
    }
    for (const entry of result.results.filter((item) => item.status === 'unknown')) {
      const where = entry.resource ? `${entry.resource.file}:${entry.resource.line}` : '';
      lines.push(`${COLORS.high}UNKNOWN${COLORS.reset} ${entry.checkId}  ${entry.name}`);
      if (where) lines.push(`  ${COLORS.dim}${where}  ${entry.reason ?? ''}${COLORS.reset}`);
    }
    for (const probe of result.probes) {
      lines.push(`${COLORS.high}NO CREDENTIAL${COLORS.reset} ${probe.id}  ${probe.name}`);
      lines.push(`  ${COLORS.dim}${probe.provider}: ${probe.api}${COLORS.reset}`);
      lines.push(`  ${COLORS.dim}${probe.why} This tree holds ${probe.provider} configuration (${probe.triggeredBy}), so the question is live.${COLORS.reset}`);
    }
    for (const source of result.graph.unreadable) {
      lines.push(`${COLORS.critical}UNREAD  ${COLORS.reset} ${source.path}: ${source.reason}`);
    }
    for (const entry of result.graph.excluded) {
      lines.push(`${COLORS.dim}EXCLUDED${COLORS.reset} ${entry.path}: ${entry.reason}`);
    }
    const counts = result.counts;
    lines.push('');
    lines.push(
      `${counts.resources} resources in ${result.graph.sources.length} files, ` +
        `${counts.checks} checks in the pack: ` +
        `${counts.failed} failed, ${counts.unknown} unknown, ${counts.skipped} skipped, ${counts.passed} passed`,
    );
    if (result.probesConsidered > 0) {
      // The count is stated even when it is zero: "0 of 25 probed" is a number a
      // reader can act on, and a missing line is the false clean this exists for.
      lines.push(
        `${counts.needsCredentials} of ${result.probesConsidered} live probes need a cloud credential and were not answered` +
          `${counts.needsCredentials > 0 ? '; each is named above with the call that would answer it' : ''}`,
      );
    }
    if (result.graph.unreadable.length > 0) {
      lines.push(`${COLORS.high}${result.graph.unreadable.length} file(s) could not be analysed and are named above${COLORS.reset}`);
    }
    const text = `${lines.join('\n')}\n`;
    if (args.output) writeFileSync(args.output, text);
    else await writeAll(process.stdout, text);
  }

  if (result.counts.files === 0) {
    console.error(`${COLORS.high}Nothing analysed: no Terraform, Terraform state, Kubernetes, Dockerfile, CloudFormation, ARM template, Azure or GCP export, or IAM policy file under ${target}.${COLORS.reset}`);
    return 2;
  }
  if (result.counts.resources === 0 && result.graph.unreadable.length === 0) {
    console.error(`${COLORS.high}Nothing analysed: the files under ${target} hold no infrastructure resource a check can read.${COLORS.reset}`);
    return 2;
  }
  if (result.counts.resources === 0 && result.graph.unreadable.length > 0) {
    console.error(`${COLORS.critical}Nothing analysed: every infrastructure file failed to parse, and each is named above.${COLORS.reset}`);
    return 2;
  }
  return result.counts.failed > 0 ? 1 : 0;
}

/** Per-framework counts, so a scan says what it covered rather than one total. */
function summariseFrameworks(result: IacScanResult): Array<{
  framework: string;
  files: number;
  resources: number;
  failed: number;
  unknown: number;
  passed: number;
  skipped: number;
}> {
  const frameworks = new Set<string>([...result.graph.sources.map((source) => source.framework)]);
  return [...frameworks].sort().map((framework) => {
    const sources = result.graph.sources.filter((source) => source.framework === framework);
    const results = result.results.filter((entry) => entry.framework === framework);
    return {
      framework,
      files: sources.length,
      resources: sources.reduce((total, source) => total + source.resources, 0),
      failed: results.filter((entry) => entry.status === 'failed').length,
      unknown: results.filter((entry) => entry.status === 'unknown').length,
      passed: results.filter((entry) => entry.status === 'passed').length,
      skipped: results.filter((entry) => entry.status === 'skipped').length,
    };
  });
}

// Handle compliance command: map a contract document's findings to framework controls.
async function handleCompliance(args: ParsedArgs): Promise<number> {
  if (!args.findings) {
    console.error(
      `${COLORS.critical}Error: --findings <file> is required. Produce one with \`arniko scan --format json -o scan.json\`.${COLORS.reset}`,
    );
    return 2;
  }
  const { buildComplianceReport, renderComplianceMarkdown, renderComplianceSummary } = await import(
    './compliance/audit-report.js'
  );
  const { assertContractDocument, ContractValidationError } = await import('./contract/validate.js');
  const { FRAMEWORKS } = await import('./compliance/control-mappings.js');
  const { canonicalJsonPretty } = await import('./contract/canonical.js');

  const unknown = args.frameworks.filter((name) => !FRAMEWORKS.includes(name as never));
  if (unknown.length > 0) {
    console.error(
      `${COLORS.critical}Error: unknown framework ${unknown.join(', ')}. Known: ${FRAMEWORKS.join(', ')}.${COLORS.reset}`,
    );
    return 2;
  }

  let document: unknown;
  try {
    document = JSON.parse(readFileSync(args.findings, 'utf8'));
  } catch (error) {
    console.error(
      `${COLORS.critical}Error: ${args.findings} could not be read as JSON: ${error instanceof Error ? error.message : String(error)}${COLORS.reset}`,
    );
    return 1;
  }

  // A document that is not a contract document is an error, not an empty scan.
  try {
    assertContractDocument(document);
  } catch (error) {
    if (error instanceof ContractValidationError) {
      console.error(`${COLORS.critical}Error: ${args.findings} is not an arniko.findings/2 document.${COLORS.reset}`);
      for (const issue of error.issues) console.error(`  ${issue}`);
      return 1;
    }
    throw error;
  }

  const report = buildComplianceReport(document, {
    frameworks: args.frameworks.length > 0 ? (args.frameworks as never) : undefined,
  });

  // Untyped `--format` means the Markdown report. A name typed and then
  // answered with Markdown is the fault the parser's own JUnit comment names,
  // so every other name is a refusal.
  const format = args.formatGiven ? args.format : 'md';
  if (format !== 'json' && format !== 'md') {
    // A name typed and ignored is how a pipeline reads the wrong artefact, so the
    // refusal says which command does write what was asked for.
    const writer =
      format === 'sarif' || FORMATS[format as OutputFormat]
        ? `\`arniko scan\` writes ${formatNamesInUse()}`
        : `\`arniko sbom\` writes ${SBOM_FORMATS.join(' or ')}`;
    console.error(
      `${COLORS.critical}Error: ${format} is not a compliance format.${COLORS.reset} This command writes md or json; ${writer}.`,
    );
    return 2;
  }

  const output =
    format === 'json' ? `${canonicalJsonPretty(report)}\n` : `${renderComplianceMarkdown(report)}\n`;
  if (args.output) {
    writeFileSync(args.output, output);
    await writeAll(process.stderr, `${renderComplianceSummary(report)}\n${COLORS.dim}written to ${args.output}${COLORS.reset}\n`);
  } else {
    await writeAll(process.stdout, output);
    await writeAll(process.stderr, `${renderComplianceSummary(report)}\n`);
  }

  // A report of a scan that did not finish is written, and the exit code says
  // so: a pipeline that reads only the status must not treat it as a completed
  // analysis.
  return report.scan.status === 'completed' ? 0 : 1;
}
// Handle context command: measure deployment exposure from the manifests in the tree.
async function handleContext(args: ParsedArgs): Promise<number> {
  const { buildTopology } = await import('./context/topology.js');
  const { renderTopologyText, topologyToJson } = await import('./context/render.js');
  const { exposureForFindings } = await import('./context/exposure.js');

  const target = resolve(args.target);
  try {
    if (!statSync(target).isDirectory()) throw new Error('not a directory');
  } catch {
    console.error(`${COLORS.critical}Error: ${target} is not a directory that can be analysed.${COLORS.reset}`);
    return 1;
  }
  const topology = await buildTopology(target);

  let findings = null;
  if (args.findings) {
    const document = JSON.parse(readFileSync(args.findings, 'utf8'));
    const list = Array.isArray(document) ? document : (document.findings ?? []);
    findings = exposureForFindings(
      topology,
      list.map((finding: { file?: string; line?: number; title?: string; severity?: string }) => ({
        file: String(finding.file ?? ''),
        line: finding.line,
        title: finding.title,
        severity: finding.severity,
      })),
      // Scanners report the absolute path they were handed, so a finding is
      // resolved against the target rather than against the process cwd.
      target
    );
  }

  const output =
    args.format === 'json'
      ? topologyToJson(topology, findings ?? undefined)
      : renderTopologyText(topology, { root: target, findings: findings ?? undefined });

  if (args.output) {
    writeFileSync(args.output, output);
    console.error(`Context written to ${args.output}`);
  } else {
    writeFileSync(1, output);
  }

  return 0;
}

/**
 * `arniko shield` — the Lokahi gate the middleware and the MCP tool run.
 *
 * Both branches used to print things nobody measured: `--metrics` printed four
 * constants (1,245 checks, 23 blocked, 12 ms) on every invocation, and `--check`
 * matched a regular expression against five words and called it a verdict. A
 * security tool that reports a number it did not compute is the failure this
 * product exists to correct, and these were the only two figures in the CLI with
 * no source at all.
 *
 * So: the check is the real shield — the WASM capability gate, the injection
 * pattern list and the secret/PII redaction, the same code path
 * `arnikoMiddleware` and `arniko_shield_check` use — and every figure printed is
 * one this invocation computed. There is no cross-run metrics store anywhere in
 * this product, so `--metrics` says that rather than inventing one; it is not a
 * placeholder that can drift away from a real number.
 */
async function handleShield(args: ParsedArgs): Promise<number> {
  if (args.metrics) {
    console.error(
      `${COLORS.high}arniko shield keeps no metrics.${COLORS.reset} Nothing in this build records check counts, block ` +
        'counts or latency across runs, so there is no figure to print. Run the shield per input ' +
        '(`arniko shield --check <text>`), or use the middleware, whose quota is per process.'
    );
    return 2;
  }

  if (args.check !== null) {
    const started = Date.now();
    const shield = new SecurityShield();
    const result = await shield.checkRequest('cli', args.check);
    const elapsedMs = Date.now() - started;

    console.log(`${COLORS.bold}Lokahi shield${COLORS.reset}`);
    console.log(`  input      ${args.check.length} characters, ~${Math.ceil(args.check.length / 4)} tokens`);
    console.log(`  verdict    ${result.allowed ? `${COLORS.low}allowed${COLORS.reset}` : `${COLORS.critical}refused${COLORS.reset}`}`);
    if (result.reason) console.log(`  reason     ${result.reason}`);
    if (result.sanitizedInput && result.sanitizedInput !== args.check) {
      console.log(`  redacted   ${result.sanitizedInput}`);
    }
    console.log(`  elapsed    ${elapsedMs}ms (this invocation)`);
    return result.allowed ? 0 : 1;
  }

  console.error('Error: Use --check <text> with the shield command');
  return 1;
}

// Handle mcp command: JSON-RPC over stdio, protocol messages on stdout only.
async function handleMcp(): Promise<number> {
  // stdout becomes the protocol channel, so every other write in the process —
  // this CLI's own banners, an adapter's console.log further down the import
  // graph — is pointed at stderr instead. The real handle is captured first and
  // handed to the transport.
  const writeStdout = process.stdout.write.bind(process.stdout);
  process.stdout.write = ((chunk: unknown, ...rest: unknown[]) =>
    process.stderr.write(chunk as never, ...(rest as never[]))) as typeof process.stdout.write;

  const { runStdioServer } = await import('./mcp/server.js');
  return runStdioServer({
    // Resolves on the write's own callback, so the server can wait for stdout
    // to drain before the process exits below.
    write: (message: string) =>
      new Promise<void>((resolve) => {
        writeStdout(`${message}\n`, () => resolve());
      }),
    log: (message: string) => process.stderr.write(`${message}\n`),
  });
}

/**
 * `arniko lsp`: the language server an editor talks to.
 *
 * Same redirect as `arniko mcp`, for the same reason: stdout is the protocol
 * channel from here on, so every other write in the process goes to stderr. The
 * real handle is captured first and handed to the transport.
 */
async function handleLsp(): Promise<number> {
  const writeStdout = process.stdout.write.bind(process.stdout);
  process.stdout.write = ((chunk: unknown, ...rest: unknown[]) =>
    process.stderr.write(chunk as never, ...(rest as never[]))) as typeof process.stdout.write;

  const { runStdioServer } = await import('./lsp/stdio.js');
  return runStdioServer({
    write: (message: string) =>
      new Promise<void>((resolve) => {
        writeStdout(message, () => resolve());
      }),
    log: (message: string) => process.stderr.write(`${message}\n`),
  });
}

// Handle dashboard command
async function handleDashboard(args: ParsedArgs): Promise<number> {
  const { startArnikoServer } = await import('./server.js');

  console.log(`${COLORS.bold}Starting Arniko API + dashboard...${COLORS.reset}`);
  console.log(`Port: ${args.port}`);
  // The browser UI lives at /ui; the API root answers 404 by design. Print
  // the URL a person should open, not the API root (audit F7).
  console.log(`Dashboard: http://localhost:${args.port}/ui`);
  console.log(`API: http://localhost:${args.port}/api/arniko`);

  try {
    // Startup resolves a credential and applies the audit chain before it
    // listens, so it is asynchronous; a refusal to start lands here rather
    // than as an unhandled rejection.
    await startArnikoServer(args.port);
  } catch (error) {
    console.error(
      `${COLORS.critical}Could not listen on port ${args.port}: ${
        error instanceof Error ? error.message : String(error)
      }${COLORS.reset}`
    );
    return 1;
  }

  // `startArnikoServer` installed the SIGTERM/SIGINT drain, which closes the
  // listener, waits for in-flight scans and exits. The listening socket keeps
  // the process alive until then.
  return new Promise<number>(() => undefined);
}

// Verify one finding by executing a generated check in a sandbox.
async function handleVerify(args: ParsedArgs): Promise<number> {
  // One command, two artifacts: a finding to execute, or a bundle to read
  // offline. A positional path selects the bundle; `--finding` selects the
  // executable check. Combining them is a refusal, not an order of precedence.
  if (args.positional !== null) {
    if (args.finding) {
      console.error(
        `${COLORS.high}verify takes a finding or a bundle, not both${COLORS.reset} ` +
          `(got --finding and ${args.positional})`,
      );
      return 2;
    }
    const forwarded = [
      args.positional,
      ...(args.publicKey ? ['--public-key', args.publicKey] : []),
      ...(args.json ? ['--json'] : []),
    ];
    return (await import('./exporters/cli.js')).handleBundleVerify(forwarded);
  }

  if (!args.finding) {
    console.error(
      `${COLORS.high}--finding <file:line> is required, or a bundle path to verify${COLORS.reset}`,
    );
    return 2;
  }
  if (args.json || args.publicKey) {
    console.error(
      `${COLORS.high}--json and --public-key verify a bundle; --finding verifies a finding${COLORS.reset}`,
    );
    return 2;
  }
  const match = /^(.*):(\d+)$/.exec(args.finding);
  if (!match) {
    console.error(`${COLORS.high}--finding must be <file>:<line>, got '${args.finding}'${COLORS.reset}`);
    return 2;
  }
  const file = match[1] || '';
  const line = Number(match[2]);

  // The graph states are a closed set; a typo must not silently disable the veto.
  const graphStates = ['exploitable', 'reachable', 'unreachable', 'not_analysed'];
  const graphState = args.graphState ? args.graphState.trim().toLowerCase() : null;
  if (graphState && !graphStates.includes(graphState)) {
    console.error(`${COLORS.high}--graph-state must be one of ${graphStates.join(', ')}, got '${args.graphState}'${COLORS.reset}`);
    return 2;
  }
  // A manual answer is offered as the same provider the scan pipeline hands
  // over, so `verify` has one gate rather than two.
  const manualGraph: ReachabilityProbe | undefined = graphState
    ? {
        id: 'graph',
        version: 'manual',
        async probe() {
          if (graphState === 'unreachable') {
            return { status: 'analysed', analysisId: 'manual', reachable: false, sinkConfirmed: false, path: [] };
          }
          if (graphState === 'reachable' || graphState === 'exploitable') {
            return { status: 'analysed', analysisId: 'manual', reachable: true, sinkConfirmed: graphState === 'exploitable', path: [] };
          }
          return { status: 'inconclusive', analysisId: 'manual', reason: args.graphReason || 'not analysed' };
        },
      }
    : undefined;
  const { verifyFinding } = await import('./verify/index.js');
  const record = await verifyFinding({
    finding: { file, line, cwe: args.cwe || undefined },
    projectRoot: process.cwd(),
    ...(manualGraph ? { reachabilityProvider: manualGraph } : {}),
  });

  // The record is the output; the verdict line is so a person does not have to
  // read JSON to see what happened.
  console.log(JSON.stringify(record, null, 2));
  const colour = record.verdict === 'proven' ? COLORS.critical : record.verdict === 'not-reproducible' ? COLORS.low : COLORS.high;
  console.error(`${colour}${record.verdict}${COLORS.reset} ${COLORS.dim}${record.reason}${COLORS.reset}`);

  if (record.verdict === 'proven') return 0;
  if (record.verdict === 'not-reproducible') return 1;
  return 2;
}

/**
 * `arniko ci`: the pull request check.
 *
 * The comment is the command's stdout unless `-o` names a file, so
 * `arniko ci ... > comment.md` and `--output` mean the same thing. Everything
 * else goes to stderr: progress, the outcome, and the two coverage lines, which
 * are printed even when the comment is not written wherever this is running.
 *
 * The exit code is the outcome, so a pipeline reads it directly. See `CI EXIT
 * CODES` in the help text and `docs/ci.md` for what each one means.
 */
async function handleCi(args: ParsedArgs): Promise<number> {
  try {
    if (!args.base || !args.head) {
      throw new CiUsageError(
        'arniko ci needs --base <ref|dir> and --head <ref|dir>, for example --base origin/main --head HEAD'
      );
    }
    // The default fails on a critical finding the analysis walked a path to. It
    // is not `exploitable`: that state needs executable proof, which no scanner
    // produces and which this command does not run, so a default naming it would
    // never fire. A policy that names `exploitable` is for a pipeline that runs
    // `arniko verify` and attaches the proof.
    const failOn = parseFailOn(args.failOn.length > 0 ? args.failOn.join(',') : 'reachable:critical');
    return await runCiInRepository(args, { base: args.base, head: args.head }, failOn, `${args.base} and ${args.head}`);
  } catch (error) {
    return ciFailure(error, 'arniko ci');
  }
}

/**
 * `arniko pre-commit`: the same gate, run against the staged index.
 *
 * The head side is a commit built from the index and nothing else, so an edit
 * that is not staged cannot pass the hook and a staged one cannot be missed. See
 * `src/ci/precommit.ts` for why the default policy is a severity here.
 */
async function handlePreCommit(args: ParsedArgs): Promise<number> {
  try {
    const repo = resolve(args.target);
    if (!isGitRepository(repo)) {
      throw new CiUsageError(
        `${args.target} is not a git repository; run this from the stage root or pass --target`
      );
    }

    const failOn = preCommitPolicy(args.failOn.length > 0 ? args.failOn.join(',') : null);
    const sides = stagedCommit(repo);
    if (sides.firstCommit) {
      console.error(
        `${COLORS.dim}First commit in this repository: nothing to compare against, so every staged finding is new.${COLORS.reset}`
      );
    }
    console.error(`${COLORS.dim}Policy: ${describePolicy(failOn)}${COLORS.reset}`);

    return await runCiInRepository(args, sides, failOn, 'the staged index against HEAD');
  } catch (error) {
    return ciFailure(error, 'arniko pre-commit');
  }
}

/**
 * `arniko completion <shell>`: the script a shell sources to complete this CLI.
 *
 * With no shell named it lists the shells and exits 1, so `arniko completion`
 * printed into a shell profile is an error rather than an empty file that
 * silently completes nothing.
 */
async function handleCompletion(args: ParsedArgs): Promise<number> {
  const shell = args.positional;
  if (shell === null) {
    console.error(`Usage: arniko completion <${SHELLS.join('|')}>`);
    console.error('  bash  source <(arniko completion bash)');
    console.error('  zsh   arniko completion zsh > "${fpath[1]}/_arniko"');
    console.error('  fish  arniko completion fish > ~/.config/fish/completions/arniko.fish');
    return 1;
  }
  try {
    // The scanner and format names come from the registries that own them, so a
    // format added to `src/exporters` is completable without a second list.
    const { FORMAT_NAMES } = await import('./exporters/registry.js');
    writeFileSync(1, completionScript(shell, { scanners: Object.keys(scanners ?? {}), formats: [...FORMAT_NAMES] }));
    return 0;
  } catch (error) {
    console.error(`${COLORS.high}${error instanceof Error ? error.message : String(error)}${COLORS.reset}`);
    return 2;
  }
}

/** The exit code for a failure that stopped the command before it could judge. */
function ciFailure(error: unknown, command: string): number {
  const message = error instanceof Error ? error.message : String(error);
  if (error instanceof CiUsageError || error instanceof GitError) {
    console.error(`${COLORS.high}${message}${COLORS.reset}`);
    return 2;
  }
  console.error(`${COLORS.high}${command} could not run: ${message}${COLORS.reset}`);
  return 2;
}

/**
 * The body both commit checks share: resolve the policy file, scan each side,
 * render the comment, print the outcome, and return the gate's exit code.
 */
async function runCiInRepository(
  args: ParsedArgs,
  sides: { base: string; head: string },
  failOn: FailOnRule[],
  label: string
): Promise<number> {
  const log = (...parts: unknown[]) => console.error(...parts);
  const graphMode = args.graph === null ? 'auto' : args.graph ? 'on' : 'off';

  const repo = resolve(args.target);
  // A side may be a directory as well as a ref, so a missing git repository is
  // only a refusal when a side names a commit. `resolveTreeSource` decides each
  // one, and its error says which of the two a name failed to be.
  const baseSource = resolveTreeSource(repo, sides.base);
  const headSource = resolveTreeSource(repo, sides.head);
  const describeSource = (source: typeof baseSource): string =>
    source.kind === 'commit' ? `${source.ref} (commit)` : `${source.path} (tree on disk)`;

  if (baseSource.kind === 'directory' || headSource.kind === 'directory') {
    log(
      `${COLORS.dim}Comparing ${describeSource(baseSource)} against ${describeSource(headSource)}; both trees are read in full.${COLORS.reset}`
    );
  }

  if (failOn.some((rule) => rule.state === 'exploitable')) {
    log(
      `${COLORS.dim}Note: no scanner produces executable proof, so a policy naming exploitable cannot fire from this command alone. Add \`arniko verify\` to the pipeline that attaches proofs, or fail on reachable.${COLORS.reset}`
    );
  }

  // A relative policy path is read from the repository, which is where a rules
  // file that belongs to the project lives. When it does, each side is read from
  // its own commit, so adding an exclusion is a visible change in policy.
  const policyArg = args.policy ?? process.env[POLICY_RULES_ENV] ?? null;
  const policyPath = policyArg ? resolve(isAbsolute(policyArg) ? policyArg : join(repo, policyArg)) : null;
  const relativePolicy = policyPath ? relative(repo, policyPath) : null;
  const insideRepository =
    relativePolicy !== null && relativePolicy !== '' && !relativePolicy.startsWith('..') && !isAbsolute(relativePolicy);
  if (policyPath && !insideRepository) {
    // A rules file the operator keeps outside the repository is one policy for
    // both sides, and it has to exist now.
    loadRuleSet(policyPath);
  }
  const rulesFor = (side: 'base' | 'head', tree: string) => {
    if (!policyPath) return [];
    if (!insideRepository) return loadRuleSet(policyPath);
    const inTree = join(tree, relativePolicy as string);
    if (!existsSync(inTree)) {
      if (side === 'head') {
        throw new CiUsageError(`no rules file at ${relativePolicy} in the head tree, but --policy names it`);
      }
      return [];
    }
    return loadRuleSet(inTree);
  };
  const rulesSource = policyPath;

  let tools = args.tools;
  if (args.all) {
    tools = allScannableTools(args.tools).tools;
  } else if (tools.length === 0) {
    tools = DEFAULT_SCAN_TOOLS;
  }

  log(`${COLORS.bold}Scanning ${label} with ${tools.length} tool(s)...${COLORS.reset}`);

  const result = await runCi(
    {
      repo,
      base: sides.base,
      head: sides.head,
      failOn,
      scope: args.scope,
      rulesFor,
      rulesSource,
      tools,
      graph: graphMode,
      report: args.onlyIntroduced ? 'introduced' : 'full',
    },
    ({ side, id, target, rules }) =>
      scanTree({
        target,
        tools,
        graph: graphMode,
        scanId: `ci-${side}:${id.slice(0, 12)}`,
        rules,
      })
  );

  const comment = renderCiComment(result, { summaryPath: args.summary });
  if (args.summary) {
    writeFileSync(args.summary, renderCiSummary(result));
    log(`${COLORS.dim}Summary written to ${args.summary}${COLORS.reset}`);
  }
  if (args.sarif) {
    const { SarifExporter } = await import('./exporters/sarif.js');
    writeFileSync(args.sarif, SarifExporter.toJson(ciSarif(result, { toolVersion: packageVersion() })));
    log(`${COLORS.dim}SARIF written to ${args.sarif}${COLORS.reset}`);
  }

  if (args.output) {
    writeFileSync(args.output, `${comment}\n`);
    log(`${COLORS.dim}Comment written to ${args.output}${COLORS.reset}`);
  } else {
    writeFileSync(1, `${comment}\n`);
  }

  const colour =
    result.gate.outcome === 'pass'
      ? COLORS.low
      : result.gate.outcome === 'policy_failed'
        ? COLORS.critical
        : COLORS.high;
  log(`${colour}${result.gate.outcome}${COLORS.reset} ${COLORS.dim}exit ${result.gate.exitCode}${COLORS.reset}`);
  log(`${COLORS.dim}${scannerCoverage(result.head.document)}${COLORS.reset}`);
  log(`${COLORS.dim}${fileCoverage(result)}${COLORS.reset}`);

  return result.gate.exitCode;
}

/** Commands that register subcommands and print their own help. */
const SELF_HELPING = new Set(['graph', 'loop', 'benchmark', 'feeds', 'pool', 'deps', 'operator', 'check', 'review', 'install', 'version-doctor', 'doctor', 'export', 'skill']);

/** Every top-level verb, so `--help` can name the verb it is helping with. */
const TOP_LEVEL_VERBS = new Set([
  'scan', 'cost', 'sbom', 'export', 'iac', 'compliance', 'context', 'shield',
  'mcp', 'mcp-scan', 'lsp', 'dashboard', 'operator', 'graph', 'loop', 'deps',
  'energy', 'banking', 'rules', 'verify', 'benchmark', 'version-doctor',
  'doctor', 'feeds', 'pool', 'ci', 'review', 'install', 'pre-commit',
  'completion', 'check', 'skill',
]);

/**
 * Clean verb help for a command with no help of its own (T-335).
 *
 * The verb is named first, then the top-level help follows, so
 * `arniko scan --help` and `arniko ci --help` say which command was asked
 * about instead of only ever printing the general text — and nothing runs.
 */
function showVerbHelp(command: string): void {
  if (command === 'mcp-scan') {
    console.log(
      'Usage: arniko mcp-scan <target> [--baseline <pins.json>] [--pin <out.json>] [--format table|json|sarif]\n' +
        '  Scan MCP configs (.mcp.json, mcp.json), SKILL.md files and saved tools/list\n' +
        '  snapshots offline. Zero egress: no server is contacted or executed.\n' +
        '  --baseline <pins.json>  Approved SHA-256 snapshot pins; drift is a W003 finding\n' +
        '  --pin <out.json>        Write the current snapshot pins to this file\n' +
        '  --format <type>         table (default), json or sarif\n' +
        '  Exit code: 0 no findings in the analysed subset, 1 findings present,\n' +
        '             2 nothing was scanned or the pin baseline could not be read',
    );
    return;
  }
  console.log(`Usage: arniko ${command} [options]\n`);
  showHelp();
}

/**
 * The arguments after the verb, wherever the verb actually sits.
 *
 * `dispatchArgv` assumed the verb is the first argument; a global
 * flag before it (`arniko --format json graph build`) handed the verb
 * itself to the command as a subcommand.
 */
function argvAfterVerb(command: string | null): string[] {
  const argv = process.argv.slice(2);
  if (command === null) return argv;
  const index = argv.indexOf(command);
  return index >= 0 ? argv.slice(index + 1) : argv.slice(1);
}


// Where the advisory database lives. `arniko deps update` writes it and
// `arniko deps scan` reads it, so both resolve the same default: an operator who
// runs one then the other needs no flag, and an air-gapped operator who copies a
// file in names it once with --db or ARNIKO_ADVISORY_DB.
function defaultAdvisoryDatabase(): string {
  return process.env.ARNIKO_ADVISORY_DB || join(homedir(), '.arniko', 'advisories.sqlite');
}

interface DepsArgs {
  subcommand: string | null;
  database: string;
  target: string;
  ecosystems: string[];
  from: Array<[string, string]>;
  offline: boolean;
  baseUrl: string | null;
  maxAgeDays: number | null;
  failOn: string;
  format: 'json' | 'table';
  help: boolean;
}

function parseDepsArgs(argv: string[]): DepsArgs {
  const parsed: DepsArgs = {
    subcommand: null,
    database: defaultAdvisoryDatabase(),
    target: '.',
    ecosystems: [],
    from: [],
    offline: false,
    baseUrl: null,
    maxAgeDays: null,
    failOn: 'high',
    format: 'table',
    help: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const next = (): string => {
      index += 1;
      const value = argv[index];
      if (value === undefined) throw new Error(`${arg} needs a value`);
      return value;
    };
    switch (arg) {
      case '--db':
        parsed.database = next();
        break;
      case '--target':
        parsed.target = next();
        break;
      case '--ecosystem':
        parsed.ecosystems = next().split(',').map((name) => name.trim()).filter(Boolean);
        break;
      case '--from': {
        const value = next();
        const equals = value.indexOf('=');
        if (equals <= 0) throw new Error('--from takes <ecosystem>=<zip-or-directory>');
        parsed.from.push([value.slice(0, equals), value.slice(equals + 1)]);
        break;
      }
      case '--offline':
        parsed.offline = true;
        break;
      case '--base-url':
        parsed.baseUrl = next();
        break;
      case '--max-age-days':
        parsed.maxAgeDays = Number(next());
        break;
      case '--fail-on':
        parsed.failOn = next();
        break;
      case '--format':
        parsed.format = next() === 'json' ? 'json' : 'table';
        break;
      case '--help':
      case '-h':
        parsed.help = true;
        break;
      default:
        if (arg.startsWith('-')) throw new Error(`Unknown option: ${arg}`);
        if (!parsed.subcommand) parsed.subcommand = arg;
        break;
    }
  }
  return parsed;
}

const SEVERITY_ORDER = ['info', 'low', 'medium', 'high', 'critical'];

/**
 * `arniko deps update` — the only network step, and the only place the read date
 * is set.
 */
async function handleDepsUpdate(args: DepsArgs): Promise<number> {
  const { ECOSYSTEMS } = await import('./dependencies/ecosystems.js');
  const { updateAdvisoryDatabase } = await import('./dependencies/database/update.js');
  const ecosystems = args.ecosystems.length > 0 ? args.ecosystems : [...ECOSYSTEMS];
  const fromPaths: Record<string, string> = {};
  for (const [ecosystem, path] of args.from) fromPaths[ecosystem] = resolve(path);

  const summary = await updateAdvisoryDatabase({
    output: resolve(args.database),
    // Only when --ecosystem was given: an unnamed ecosystem would otherwise be
    // fetched over the network, so `--from npm=<dir>` would quietly download the
    // other three archives and an air-gapped update would look like it succeeded.
    ecosystems: (args.ecosystems.length > 0 ? ecosystems : undefined) as never,
    fromPaths: fromPaths as never,
    offline: args.offline,
    baseUrl: args.baseUrl ?? undefined,
    toolVersion: packageVersion(),
  });

  if (args.format === 'json') {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return 0;
  }

  const lines = [`${COLORS.bold}Advisory database${COLORS.reset} ${summary.path}`];
  for (const entry of summary.ecosystems) {
    const rejected = entry.rejected > 0 ? `, ${COLORS.high}${entry.rejected} rejected${COLORS.reset}` : '';
    lines.push(
      `  ${entry.ecosystem}: ${entry.records} records, ${entry.advisories} advisories${rejected} ` +
        `${COLORS.dim}read ${entry.readAt} from ${entry.source}${COLORS.reset}`,
    );
    for (const sample of entry.samples.slice(0, 3)) lines.push(`    ${COLORS.dim}rejected: ${sample}${COLORS.reset}`);
  }
  lines.push(`${COLORS.dim}A scan with this database is dated: findings name the read date of the records behind them.${COLORS.reset}`);
  console.log(lines.join('\n'));
  return 0;
}

/**
 * `arniko deps scan` — offline, and honest about what it did not check.
 *
 * Three exit codes, because "no findings" and "no answer" must not look alike:
 * 0 means every package was checked against a fresh database and nothing was
 * found at or above --fail-on; 1 means something was found; 2 means nothing was
 * found but part of the tree was not checked, so the empty result proves nothing.
 * A finding outranks incomplete coverage: the thing that needs action is named
 * first, and the coverage gap is still printed beside it.
 */
async function handleDepsScan(args: DepsArgs): Promise<number> {
  const { scanDependencies } = await import('./dependencies/scan.js');
  const result = await scanDependencies({
    projectPath: resolve(args.target),
    databasePath: resolve(args.database),
    maxAgeDays: args.maxAgeDays ?? undefined,
    ecosystems: args.ecosystems.length > 0 ? (args.ecosystems as never) : undefined,
  });

  const threshold = SEVERITY_ORDER.indexOf(args.failOn);
  if (threshold < 0) {
    console.error(
      `Unknown --fail-on value "${args.failOn}". Use one of: ${SEVERITY_ORDER.join(', ')}.`,
    );
    return 1;
  }
  const failing = result.findings.filter(
    (finding) => SEVERITY_ORDER.indexOf(finding.severity) >= threshold,
  );

  if (args.format === 'json') {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    const lines: string[] = [];
    if (result.findings.length === 0) {
      lines.push(`${COLORS.bold}No dependency findings in the packages that were checked${COLORS.reset}`);
    } else {
      lines.push(`${COLORS.bold}${result.findings.length} dependency findings${COLORS.reset}`);
      const rows = result.findings.map((finding) => [
        finding.severity,
        `${finding.package.name}@${finding.package.version}`,
        finding.id,
        finding.fixedIn.length > 0 ? finding.fixedIn.join(', ') : 'none recorded',
      ]);
      const header = ['SEVERITY', 'PACKAGE', 'ADVISORY', 'FIXED IN'];
      const widths = header.map((cell, column) =>
        Math.max(cell.length, ...rows.map((row) => (row[column] ?? '').length)),
      );
      const format = (row: string[]): string =>
        row.map((cell, column) => cell.padEnd(widths[column] ?? 0)).join('  ').trimEnd();
      lines.push(format(header));
      lines.push(widths.map((width) => '-'.repeat(width)).join('  '));
      for (const row of rows) lines.push(format(row));
    }

    lines.push(
      `${COLORS.dim}packages: ${result.coverage.resolved} resolved, ${result.coverage.checked} checked ` +
        `(${result.coverage.clean} clean, ${result.coverage.matched} affected), ${result.coverage.unchecked} unchecked; ` +
        `${result.coverage.unresolved} declarations unresolved${COLORS.reset}`,
    );
    lines.push(
      result.coverage.complete
        ? `${COLORS.dim}coverage complete: every resolved package was checked against a fresh database${COLORS.reset}`
        : `${COLORS.high}coverage incomplete: the absence of a finding is not evidence that the tree is clean${COLORS.reset}`,
    );
    for (const warning of result.warnings) lines.push(`${COLORS.dim}note: ${warning}${COLORS.reset}`);
    console.log(lines.join('\n'));
  }

  if (failing.length > 0) return 1;
  return result.coverage.complete ? 0 : 2;
}

async function handleDepsCommand(argv: string[]): Promise<number> {
  let args: DepsArgs;
  try {
    args = parseDepsArgs(argv);
  } catch (error) {
    // A flag this command does not know stops the run before a scan can be
    // answered from a database the operator did not name.
    console.error(`${COLORS.critical}${error instanceof Error ? error.message : String(error)}${COLORS.reset}`);
    console.error('Run "arniko deps --help" for the options this command accepts.');
    return 2;
  }

  if (args.help || args.subcommand === null) {
    console.log(
      'Usage: arniko deps <update|scan> [options]\n' +
        '  update  fetch the OSV advisory archives and build the local database (the only network step)\n' +
        '  scan    match the lockfiles in --target against that database, offline',
    );
    return args.help ? 0 : 1;
  }

  switch (args.subcommand) {
    case 'update':
      return handleDepsUpdate(args);
    case 'scan':
      return handleDepsScan(args);
    default:
      console.log(
        'Usage: arniko deps <update|scan> [options]\n' +
          '  update  fetch the OSV advisory archives and build the local database (the only network step)\n' +
          '  scan    match the lockfiles in --target against that database, offline',
      );
      return 1;
  }
}

/**
 * `arniko mcp-scan <target>` — the first-party, zero-egress MCP/SKILL.md
 * scanner in `src/mcp-scan/`. Static by construction: the target's configs
 * are read, never contacted or executed.
 *
 * Exit codes mirror the scanner contract: 1 when findings are present, 0
 * only when files were scanned and none matched, 2 when nothing was
 * scanned or the pin baseline could not be read — an empty target is not
 * a pass.
 */
async function handleMcpScan(args: ParsedArgs): Promise<number> {
  const format = args.format;
  if (format !== 'table' && format !== 'json' && format !== 'sarif') {
    console.error(
      `${COLORS.critical}--format ${format} is not a format \`arniko mcp-scan\` writes; use one of table, json or sarif.${COLORS.reset}`,
    );
    return 2;
  }
  const target = args.targetGiven ? args.target : (args.positional ?? args.target);
  let result;
  try {
    result = scanMcpTarget(target, args.baseline ?? undefined);
  } catch (error) {
    console.error(
      `${COLORS.critical}arniko mcp-scan could not run: ${error instanceof Error ? error.message : String(error)}${COLORS.reset}`,
    );
    return 2;
  }
  if (args.pin) {
    const pinPath = resolve(args.pin);
    mkdirSync(dirname(pinPath), { recursive: true });
    writeFileSync(pinPath, serializePinDocument(result.pinDocument));
  }
  process.stdout.write(`${renderMcpScanReport(result, format)}\n`);
  if (result.scannedFiles.length === 0) return 2;
  return result.findings.length > 0 ? 1 : 0;
}

// Main entry point
/**
 * Commands that slice `process.argv` themselves.
 *
 * `arniko graph build --db x` and `arniko feeds refresh --root y` never reach
 * this parser's cases for those flags, so refusing them here would break working
 * commands. graph, loop, benchmark and deps refuse what they do not know in
 * their own parser; pool and feeds do not yet, and are listed so that a flag
 * they accept today is not turned into an error here.
 */
const SELF_PARSING = new Set([
  'graph',
  'loop',
  'benchmark',
  'pool',
  'feeds',
  'deps',
  'energy',
  'banking',
  'operator',
  'check',
  'rules',
  'review',
  'install',
  'version-doctor',
  'doctor',
  'export',
  'skill',
]);

async function main(): Promise<void> {
  const args = parseArgs();

  // Handle global flags
  if (args.version) {
    showVersion();
    process.exit(0);
  }

  // A command with subcommands prints its own help: `arniko graph --help` and
  // `arniko pool --help` describe the subcommands, not the top-level CLI, so
  // `--help` is passed through to them rather than short-circuiting here.
  const hasOwnHelp = args.command !== null && SELF_HELPING.has(args.command);
  // A command in SCOPED_HELP reads the shared parser, so it has no help of
  // its own to pass `--help` through to: answer here, with its scoped
  // section of the top-level help, before anything is dispatched.
  if (args.help && args.command !== null && Object.hasOwn(SCOPED_HELP, args.command)) {
    showScopedHelp(args.command);
    process.exit(0);
  }
  if (!args.command) {
    showHelp();
    process.exit(args.help ? 0 : 1);
  }
  // T-335: `--help`/`-h` after any verb prints help and runs nothing. A
  // verb with help of its own is delegated below but only ever sees a bare
  // `--help` (see `dispatchArgv`), so a subcommand form such as
  // `arniko graph build --help` or `arniko deps scan --help` cannot run the
  // subcommand under cover of asking for its help.
  if (args.help && !hasOwnHelp) {
    if (TOP_LEVEL_VERBS.has(args.command)) showVerbHelp(args.command);
    else showHelp();
    process.exit(0);
  }

  // The commands that parse their own arguments own their own vocabulary; for
  // every other command an unrecognised flag is refused here, before a scanner
  // runs, so a typo cannot change what was scanned and still exit 0.
  if (args.unknownFlags.length > 0 && !SELF_PARSING.has(args.command ?? '')) {
    for (const flag of args.unknownFlags) {
      console.error(`${COLORS.critical}Unknown option: ${flag}${COLORS.reset}`);
    }
    console.error(`Run "arniko --help" for the options this command accepts.`);
    process.exit(2);
  }

  // A flag Arniko cannot honour is a usage error and nothing runs: a scan that
  // ignored `--format junit` because of a typo would hand a pipeline a document
  // it cannot parse while reporting success.
  //
  // One exception: `arniko skill scan` parses `--format` itself (json|sarif,
  // in `src/skill/cli.ts`) and reports its own usage errors, including the
  // JSON error object a `--json` caller is owed. The shared parser's verdict
  // on that one flag must not pre-empt it, so for `skill` a `--format` error
  // is left to the command that owns the flag; every other error still
  // refuses here.
  const blockingErrors =
    args.command === 'skill'
      ? args.errors.filter((problem) => !problem.startsWith('--format '))
      : args.errors;
  if (blockingErrors.length > 0) {
    for (const problem of blockingErrors) console.error(`${COLORS.critical}${problem}${COLORS.reset}`);
    console.error(`Run "arniko --help" for the options this command accepts.`);
    process.exit(2);
  }

  // `--image` names the thing to scan, so it belongs to one command and cannot
  // be combined with the other way of naming it. Both are refused out loud: a
  // silently ignored flag is how a user scans their checkout while believing
  // they scanned an image.
  if (args.imageGiven) {
    if (args.command !== 'scan') {
      console.error(`${COLORS.high}--image only applies to \`arniko scan\`.${COLORS.reset}`);
      process.exit(1);
    }
    if (args.image === null) {
      console.error(
        `${COLORS.high}--image needs an image reference, e.g. --image alpine:3.19.${COLORS.reset}`,
      );
      process.exit(1);
    }
    if (args.targetGiven) {
      console.error(
        `${COLORS.high}--image and --target name two different targets; give one.${COLORS.reset}`,
      );
      process.exit(1);
    }
    if (args.all) {
      // `--all` is every scanner that reads a directory, and most of them would
      // answer a container reference by looking for a path by that name. Naming
      // the tools that read an image is the only set that is honest here.
      console.error(
        `${COLORS.high}--all scans a directory; with --image, name the tools, e.g. --tools trivy.${COLORS.reset}`,
      );
      process.exit(1);
    }
  }

  let exitCode = 0;

  // T-335: a self-helping command asked for help receives exactly
  // `['--help']` — never its subcommand, and never `-h`, which several of
  // those parsers do not recognise and would treat as a reason to run.
  const dispatchArgv = args.help ? ['--help'] : argvAfterVerb(args.command);

  try {
    switch (args.command) {
      case 'scan':
        exitCode = await handleScan(args);
        break;
      case 'cost':
        exitCode = await handleCost(args);
        break;
      case 'sbom':
        exitCode = await handleSbom(args);
        break;
      case 'export':
        exitCode = await (await import('./exporters/cli.js')).handleExportCommand(
          dispatchArgv,
        );
        break;
      case 'iac':
        exitCode = await handleIac(args);
        break;
      case 'compliance':
        exitCode = await handleCompliance(args);
        break;
      case 'context':
        exitCode = await handleContext(args);
        break;
      case 'shield':
        exitCode = await handleShield(args);
        break;
      case 'mcp':
        exitCode = await handleMcp();
        break;
      case 'mcp-scan':
        exitCode = await handleMcpScan(args);
        break;
      case 'lsp':
        exitCode = await handleLsp();
        break;
      case 'dashboard':
        exitCode = await handleDashboard(args);
        break;
      case 'operator':
        exitCode = await (await import('./operator/cli.js')).handleOperatorCommand(dispatchArgv);
        break;
      case 'graph':
        exitCode = await (await import('./graph/cli.js')).handleGraphCommand(dispatchArgv);
        break;
      case 'loop':
        exitCode = await (await import('./loop/cli.js')).handleLoopCommand(dispatchArgv);
        break;
      case 'deps':
        exitCode = await handleDepsCommand(dispatchArgv);
        break;
      case 'energy':
        exitCode = await handleEnergyCommand(dispatchArgv);
        break;
      case 'banking':
        exitCode = await handleBankingCommand(dispatchArgv);
        break;
      case 'rules':
        exitCode = await (await import('./rules/cli.js')).handleRulesCommand(dispatchArgv);
        break;
      case 'verify':
        exitCode = await handleVerify(args);
        break;
      case 'benchmark':
        exitCode = await (await import('./benchmark/cli.js')).handleBenchmarkCommand(
          dispatchArgv,
        );
        break;
      case 'version-doctor':
        exitCode = await (await import('./version/cli.js')).handleVersionDoctorCommand(
          dispatchArgv,
        );
        break;
      case 'doctor':
        exitCode = await (await import('./cli/doctor.js')).handleDoctorCommand(dispatchArgv);
        break;
      case 'feeds':
        exitCode = await (await import('./cliFeeds.js')).handleFeedsCommand(dispatchArgv);
        break;
      case 'pool':
        exitCode = await (await import('./pool/cli.js')).handlePoolCommand(dispatchArgv);
        break;
      case 'ci':
        exitCode = await handleCi(args);
        break;
      case 'review':
        exitCode = await (await import('./review/cli.js')).handleReviewCommand(dispatchArgv);
        break;
      case 'install':
        exitCode = await (await import('./install/cli.js')).handleInstallCommand(dispatchArgv);
        break;
      case 'skill':
        exitCode = await (await import('./skill/cli.js')).handleSkillCommand(process.argv.slice(3));
        break;
      case 'pre-commit':
        exitCode = await handlePreCommit(args);
        break;
      case 'completion':
        exitCode = await handleCompletion(args);
        break;
      case 'check':
        exitCode = await (await import('./extensions/cli.js')).handleCheckCommand(dispatchArgv);
        break;
      default:
        console.error(`Unknown command: ${args.command}`);
        showHelp();
        exitCode = 1;
    }
  } catch (error) {
    console.error(`${COLORS.critical}Error: ${error instanceof Error ? error.message : String(error)}${COLORS.reset}`);
    exitCode = 1;
  }

  // T-335: asking for help is not a failure. `arniko loop --help` prints
  // its help and returns 1 (its handler treats a missing subcommand as a
  // usage error even when the help flag is set); with help normalised to a
  // bare `--help` above, that 1 can only be the help path, so it is 0.
  if (args.help && args.command !== null && SELF_HELPING.has(args.command) && exitCode === 1) {
    exitCode = 0;
  }

  process.exit(exitCode);
}

// Run main
main().catch((err) => {
  console.error('Fatal error:', err);
  process.exit(1);
});