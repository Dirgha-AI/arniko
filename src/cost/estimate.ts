/**
 * Scan cost preview.
 *
 * Developers want to know what a scan will cost before it runs, and nothing
 * about fanning out across 26 adapters makes the answer unknowable. This module
 * estimates CPU seconds and model tokens from the size of the target and the
 * scanners that will run, so `arniko cost` can print a budget before anything
 * starts.
 *
 * The per-scanner rates are planning constants rather than timings taken on the
 * machine that asks: a subprocess start-up cost plus a parse rate per 1,000
 * lines, chosen from what each tool actually does. Every figure is therefore a
 * range, and the range is deliberately wide. A caller that needs the real number
 * should time the scan — this is a budget, not a promise.
 *
 * Model tokens count only for adapters that send work to a model endpoint. A
 * local classifier, a regex rule engine and a secret scanner cost zero tokens,
 * and the estimate says zero instead of a rounded-up fiction.
 */

import { spawnSync } from 'child_process';
import { readdirSync, readFileSync, statSync } from 'fs';
import { join, extname, basename } from 'path';

export interface CostRange {
  low: number;
  high: number;
}

export interface ToolCost {
  tool: string;
  cpuSeconds: CostRange;
  modelTokens: CostRange;
  /** What this scanner's figure assumes. */
  basis: string;
}

export interface CostPreview {
  target: string;
  /** `target` measured the whole path; `diff` measured only the files that changed. */
  mode: 'target' | 'diff';
  /** The revision a diff preview compared against. */
  diffRef?: string;
  files: number;
  sourceFiles: number;
  lines: number;
  sourceLines: number;
  bytes: number;
  tools: string[];
  cpuSeconds: CostRange;
  wallSeconds: CostRange;
  modelTokens: CostRange;
  /** Provider spend, or `null` when no token price was supplied. */
  modelSpendUSD: CostRange | null;
  perTool: ToolCost[];
  /** Requested scanners with no measured rate; they are priced at the default. */
  unratedTools: string[];
  assumptions: string[];
}

export interface CostPreviewOptions {
  target: string;
  tools: string[];
  /** Scanners that run at the same time. Defaults to 3, what `arniko scan` uses. */
  concurrency?: number;
  /** USD per million model tokens; omit when the provider price is not known. */
  tokenPricePerMillion?: number | null;
  /**
   * Measure only the files changed against this git revision, which is what a
   * pull-request scan reads. `arniko cost --diff` passes the working tree's
   * HEAD; a CI job passes the base branch.
   */
  diff?: string;
}

interface ToolRate {
  /** Cost of starting the process, in milliseconds. */
  startupMs: number;
  /** Parse and analysis cost per 1,000 lines, in milliseconds. */
  perKlocMs: number;
  /** Which lines the scanner reads; `none` means its cost is not size-driven. */
  scope: 'source' | 'all' | 'none';
  /** Tokens one run sends to a model endpoint, when the scanner uses one. */
  modelTokens?: CostRange;
  basis: string;
}

/** How far a real scan may drift from a planning rate, in each direction. */
const CPU_RANGE: CostRange = { low: 0.6, high: 2.5 };

const DEFAULT_RATE: ToolRate = {
  startupMs: 1000,
  perKlocMs: 100,
  scope: 'source',
  basis: 'no measured rate for this scanner; priced like a syntax-aware code scanner',
};

/**
 * Planning rates per scanner, in milliseconds.
 *
 * `opengrep`, `betterleaks` and `bearer` are measured. On 24 November 2026 this
 * module was calibrated by timing them on two real trees on the development
 * machine, after a warm-up run:
 *
 *   opengrep 2.0.0, one local rule, warm
 *     node_modules/hono    141 ms over     822 lines  (start-up and rule load)
 *     arniko-v5/src        336 ms over  39,346 lines  (5.8 ms/kloc)
 *   betterleaks 1.10.1, --no-git --redact, warm
 *     node_modules/hono     41 ms over     822 lines  (start-up)
 *     arniko-v5/src        166 ms over  39,346 lines  (3.2 ms/kloc)
 *
 * Those two were then measured again on the 2-core GitHub runner, where the same
 * betterleaks command over 39,360 lines took 1,156 ms — seven times the idle
 * laptop figure, because a run inside the suite shares two cores with every
 * other test file. Both rates below are the runner's, not the laptop's: a
 * planning budget that under-promises is a worse failure than one that
 * over-promises, and the calibration test fails a run that beats the predicted
 * high by more than its allowance rather than one that beats the low.
 *   bearer 2.1.3, --report security
 *     arniko-v5/crates   1,352 ms over     761 lines
 *     arniko-v5/src     26,430 ms over  39,185 lines  (650 ms/kloc)
 *
 * Two things those numbers say. Opengrep and betterleaks are cheap — a second or
 * less on this tree — because they are regex and pattern engines. Bearer is not:
 * its data-flow analysis costs roughly 650 ms per thousand lines, twice codeql's
 * rate and sixty-five times opengrep's, so it is the scanner to leave out of a
 * plan with a wall-clock budget rather than the one to undersell. `arniko cost`
 * reports it at that measured rate.
 *
 * The figures below take the middle of those spreads, which is why the CPU range
 * is ×0.6 to ×2.5 rather than a tight bound. Every other scanner is derived from
 * a measured neighbour by what it does, and says so in its own `basis`:
 *
 * - code parsers (bandit, eslint-security, checkov, codeql) from opengrep's parse
 *   rate, more for a heavier analysis;
 * - file scanners (trivy, grype, falco, snyk, socket, owasp-dependency-check)
 *   from betterleaks' rate plus the start-up their database or service needs;
 * - model-backed scanners could not be timed here, because their runtime is the
 *   target model's latency rather than this machine's. Their start-up is a suite
 *   of probes and their tokens are per-suite planning figures, not measurements.
 *
 * A rate is a budget, not a claim about any single machine.
 */
const TOOL_RATES: Record<string, ToolRate> = {
  opengrep: { startupMs: 200, perKlocMs: 15, scope: 'source', basis: 'rule-set load, then per-line parse (measured)' },
  bearer: {
    startupMs: 1000,
    perKlocMs: 650,
    scope: 'source',
    basis: 'source-to-sink data-flow analysis, the slowest code scanner (measured)',
  },
  bandit: { startupMs: 400, perKlocMs: 20, scope: 'source', basis: 'Python AST build per file, priced from opengrep' },
  'eslint-security': { startupMs: 900, perKlocMs: 40, scope: 'source', basis: 'JS parser plus rule execution, priced from opengrep' },
  codeql: { startupMs: 5000, perKlocMs: 300, scope: 'source', basis: 'database build then query evaluation, the heaviest code scanner' },
  betterleaks: { startupMs: 250, perKlocMs: 20, scope: 'all', basis: 'regex scan per file (measured, --no-git)' },
  trufflehog: { startupMs: 500, perKlocMs: 30, scope: 'all', basis: 'betterleaks rate plus its larger detector set' },
  trivy: { startupMs: 1200, perKlocMs: 5, scope: 'all', basis: 'vulnerability database load plus betterleaks-rate file reads' },
  grype: { startupMs: 800, perKlocMs: 4, scope: 'all', basis: 'vulnerability database load, no image pull' },
  'osv-scanner': { startupMs: 800, perKlocMs: 5, scope: 'all', basis: 'advisory database load plus lockfile matching, priced from grype' },
  syft: { startupMs: 700, perKlocMs: 8, scope: 'all', basis: 'package cataloguing per file, priced from betterleaks' },
  scorecard: { startupMs: 3000, perKlocMs: 1, scope: 'all', basis: 'repository API and git-history checks, priced from snyk\'s service round trip' },
  gosec: { startupMs: 500, perKlocMs: 25, scope: 'source', basis: 'Go SSA build per file, priced from bandit' },
  detekt: { startupMs: 1500, perKlocMs: 30, scope: 'source', basis: 'Kotlin parse and rule execution on the JVM, priced from opengrep plus JVM start' },
  spotbugs: { startupMs: 3000, perKlocMs: 40, scope: 'all', basis: 'JVM start plus bytecode analysis, priced from codeql' },
  checkov: { startupMs: 500, perKlocMs: 25, scope: 'source', basis: 'IaC framework detection per file, priced from opengrep' },
  falco: { startupMs: 150, perKlocMs: 2, scope: 'all', basis: 'rule file evaluation, the cheapest file scanner' },
  snyk: { startupMs: 1000, perKlocMs: 5, scope: 'all', basis: 'dependency resolution plus a service round trip' },
  socket: { startupMs: 1000, perKlocMs: 5, scope: 'all', basis: 'manifest upload plus a service round trip' },
  'owasp-dependency-check': {
    startupMs: 4000,
    perKlocMs: 5,
    scope: 'all',
    basis: 'JVM start plus NVD database load',
  },
  garak: {
    startupMs: 45000,
    perKlocMs: 0,
    scope: 'none',
    modelTokens: { low: 20000, high: 200000 },
    basis: 'probe suite against the target endpoint; tokens are the probes (not timed here)',
  },
  promptfoo: {
    startupMs: 60000,
    perKlocMs: 0,
    scope: 'none',
    modelTokens: { low: 30000, high: 300000 },
    basis: 'eval suite against the target model (not timed here)',
  },
  deepteam: {
    startupMs: 60000,
    perKlocMs: 0,
    scope: 'none',
    modelTokens: { low: 40000, high: 400000 },
    basis: 'adversarial generation against the target model (not timed here)',
  },
  purpleLlama: {
    startupMs: 90000,
    perKlocMs: 0,
    scope: 'none',
    modelTokens: { low: 50000, high: 500000 },
    basis: 'benchmark suites against the target model (not timed here)',
  },
  'agentic-security': {
    startupMs: 45000,
    perKlocMs: 0,
    scope: 'none',
    modelTokens: { low: 20000, high: 200000 },
    basis: 'agent attack scenarios against the target endpoint (not timed here)',
  },
  'indirect-injection': {
    startupMs: 45000,
    perKlocMs: 0,
    scope: 'none',
    modelTokens: { low: 20000, high: 200000 },
    basis: 'injected-document probes against the target endpoint (not timed here)',
  },
  'owasp-llm-top10': {
    startupMs: 45000,
    perKlocMs: 0,
    scope: 'none',
    modelTokens: { low: 20000, high: 200000 },
    basis: 'OWASP LLM category probes against the target endpoint (not timed here)',
  },
  rebuff: { startupMs: 15000, perKlocMs: 0, scope: 'none', basis: 'canary-token probes, no model spend' },
  'llm-guard': { startupMs: 4000, perKlocMs: 0, scope: 'none', basis: 'local classifier, no model spend' },
  nemoGuardrails: { startupMs: 4000, perKlocMs: 0, scope: 'none', basis: 'local rails evaluation, no model spend' },
  vigil: { startupMs: 4000, perKlocMs: 0, scope: 'none', basis: 'local probe set, no model spend' },
  'tool-attestation': { startupMs: 2000, perKlocMs: 0, scope: 'none', basis: 'manifest attestation, no model spend' },
  'slsa-model': { startupMs: 1000, perKlocMs: 0, scope: 'none', basis: 'provenance metadata read, no model spend' },
};

/** Directories that are never part of what a scanner reasons about. */
const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  '.pnpm-store',
  '.idea',
  '.vscode',
  'vendor',
  'target',
  '.venv',
  'venv',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  '.gradle',
]);

const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.bmp',
  '.tiff',
  '.pdf',
  '.zip',
  '.gz',
  '.tgz',
  '.tar',
  '.bz2',
  '.xz',
  '.7z',
  '.wasm',
  '.node',
  '.so',
  '.dylib',
  '.dll',
  '.exe',
  '.class',
  '.jar',
  '.o',
  '.a',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.mp3',
  '.mp4',
  '.mov',
  '.webm',
  '.db',
  '.sqlite',
]);

/** Extensions a syntax-aware scanner reads. Anything else counts as `all` only. */
const SOURCE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.kts',
  '.rb',
  '.php',
  '.cs',
  '.c',
  '.h',
  '.cc',
  '.cpp',
  '.hpp',
  '.swift',
  '.scala',
  '.sh',
  '.bash',
  '.zsh',
  '.sql',
  '.tf',
  '.tfvars',
  '.json',
  '.jsonc',
  '.yaml',
  '.yml',
  '.toml',
  '.ini',
  '.cfg',
  '.groovy',
  '.lua',
  '.pl',
  '.ex',
  '.exs',
  '.vue',
  '.svelte',
  '.astro',
  '.graphql',
  '.proto',
]);

/** Files above this size are counted but not read: usually minified or generated. */
const MAX_READ_BYTES = 4 * 1024 * 1024;

export function estimateCost(options: CostPreviewOptions): CostPreview {
  const concurrency = Math.max(1, options.concurrency ?? 3);
  const tools = [...new Set(options.tools)];
  const inventory = options.diff ? measureDiff(options.target, options.diff) : measureTarget(options.target);

  const unratedTools: string[] = [];
  const perTool: ToolCost[] = tools.map((tool) => {
    const rate = TOOL_RATES[tool];
    if (!rate) unratedTools.push(tool);
    const applied = rate ?? DEFAULT_RATE;
    const kloc =
      applied.scope === 'source' ? inventory.sourceLines / 1000 : applied.scope === 'all' ? inventory.lines / 1000 : 0;
    const baseSeconds = (applied.startupMs + applied.perKlocMs * kloc) / 1000;

    return {
      tool,
      cpuSeconds: { low: round1(baseSeconds * CPU_RANGE.low), high: round1(baseSeconds * CPU_RANGE.high) },
      modelTokens: rate?.modelTokens
        ? { low: rate.modelTokens.low, high: rate.modelTokens.high }
        : { low: 0, high: 0 },
      basis: applied.basis,
    };
  });

  const cpuSeconds = sumRange(perTool.map((tool) => tool.cpuSeconds));
  const modelTokens = sumRange(perTool.map((tool) => tool.modelTokens));
  const longest = perTool.reduce<CostRange>((worst, tool) => ({
    low: Math.max(worst.low, tool.cpuSeconds.low),
    high: Math.max(worst.high, tool.cpuSeconds.high),
  }), { low: 0, high: 0 });

  const wallSeconds = {
    low: round1(Math.max(longest.low, cpuSeconds.low / concurrency)),
    high: round1(Math.max(longest.high, cpuSeconds.high / concurrency)),
  };

  const tokenPrice = options.tokenPricePerMillion ?? null;
  const modelSpendUSD =
    tokenPrice === null
      ? null
      : {
          low: round4((modelTokens.low / 1_000_000) * tokenPrice),
          high: round4((modelTokens.high / 1_000_000) * tokenPrice),
        };

  const assumptions = [
    `per-scanner rates are planning constants calibrated from timed runs on one machine, not timings from the machine you are on`,
    `CPU seconds are a range: the planning rate ×${CPU_RANGE.low} to ×${CPU_RANGE.high}; tokens are already a low-to-high range for the probes each scanner sends`,
    `wall clock assumes ${concurrency} scanners run at a time and no scanner is slowed by the network`,
    modelTokens.high === 0
      ? 'no enabled scanner sends work to a model endpoint, so the estimate is 0 tokens'
      : 'model tokens are what the model-backed scanners send; local scanners add none, and one skipped for missing configuration sends nothing',
    tokenPrice === null
      ? 'no token price was supplied, so token spend is not converted to money (--token-price to add it)'
      : `token spend uses ${tokenPrice} USD per million tokens`,
  ];
  if (inventory.skippedLargeFiles > 0) {
    assumptions.push(`${inventory.skippedLargeFiles} file(s) over ${MAX_READ_BYTES / 1024 / 1024} MB counted by name only`);
  }
  if (options.diff) {
    assumptions.push(
      `diff mode counts the files changed against ${options.diff}; each scanner reads whole files, so their full length is the input, and untracked files are not in the diff`
    );
  }

  return {
    target: options.target,
    mode: options.diff ? 'diff' : 'target',
    ...(options.diff ? { diffRef: options.diff } : {}),
    files: inventory.files,
    sourceFiles: inventory.sourceFiles,
    lines: inventory.lines,
    sourceLines: inventory.sourceLines,
    bytes: inventory.bytes,
    tools,
    cpuSeconds,
    wallSeconds,
    modelTokens,
    modelSpendUSD,
    perTool,
    unratedTools,
    assumptions,
  };
}

interface Inventory {
  files: number;
  sourceFiles: number;
  lines: number;
  sourceLines: number;
  bytes: number;
  skippedLargeFiles: number;
}

function emptyInventory(): Inventory {
  return { files: 0, sourceFiles: 0, lines: 0, sourceLines: 0, bytes: 0, skippedLargeFiles: 0 };
}

/**
 * Counts the files that changed against a git revision.
 *
 * A pull-request scan reads the files a diff touched, not the whole repository,
 * so this measures those files at their current length. A file the diff deleted
 * contributes nothing: no scanner will read it.
 */
export function measureDiff(target: string, ref: string): Inventory {
  // `--relative` reports paths from the target rather than the repository root, so
  // a preview of a subdirectory resolves the files it was asked about; `-z` stops
  // git quoting non-ASCII names and leaves trailing spaces alone.
  const result = spawnSync(
    'git',
    ['-C', target, 'diff', '--name-only', '--relative', '-z', ref, '--'],
    { encoding: 'utf8' }
  );
  if (result.status !== 0) {
    const reason = String(result.stderr || result.error?.message || '').trim().split('\n')[0];
    throw new Error(`cannot measure a diff in ${target} against "${ref}": ${reason || 'git diff failed'}`);
  }

  const inventory = emptyInventory();
  for (const path of String(result.stdout ?? '').split('\0')) {
    if (!path) continue;
    const full = join(target, path);
    try {
      if (statSync(full).isFile()) countFile(full, inventory);
    } catch {
      // A file the diff removed: nothing left to scan.
    }
  }
  return inventory;
}

/** Counts the files, lines and bytes the scanners will be pointed at. */
export function measureTarget(target: string): Inventory {
  const inventory = emptyInventory();

  let stat;
  try {
    stat = statSync(target);
  } catch {
    return inventory;
  }

  if (stat.isFile()) {
    countFile(target, inventory);
    return inventory;
  }

  const walk = (directory: string): void => {
    let entries;
    try {
      entries = readdirSync(directory, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(path);
        continue;
      }
      if (entry.isSymbolicLink()) continue;
      if (entry.isFile()) countFile(path, inventory);
    }
  };

  walk(target);
  return inventory;
}

function countFile(path: string, inventory: Inventory): void {
  const extension = extname(path).toLowerCase();
  if (BINARY_EXTENSIONS.has(extension)) return;

  let size: number;
  try {
    const stat = statSync(path);
    if (!stat.isFile()) return;
    size = stat.size;
  } catch {
    return;
  }

  inventory.files += 1;
  inventory.bytes += size;
  const isSource = SOURCE_EXTENSIONS.has(extension) || basename(path).startsWith('Dockerfile');
  if (isSource) inventory.sourceFiles += 1;

  if (size > MAX_READ_BYTES) {
    inventory.skippedLargeFiles += 1;
    return;
  }

  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    return;
  }

  const lines = countLines(text);
  inventory.lines += lines;
  if (isSource) inventory.sourceLines += lines;
}

function countLines(text: string): number {
  if (text.length === 0) return 0;
  let lines = 1;
  for (let index = 0; index < text.length; index++) {
    if (text.charCodeAt(index) === 10) lines += 1;
  }
  return lines;
}

function sumRange(ranges: CostRange[]): CostRange {
  return ranges.reduce<CostRange>(
    (total, range) => ({ low: round1(total.low + range.low), high: round1(total.high + range.high) }),
    { low: 0, high: 0 }
  );
}

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function round4(value: number): number {
  return Math.round(value * 10000) / 10000;
}
