/**
 * Fix suggestions: data, never executed.
 *
 * A finding gets a structured suggestion — the minimum fixed version resolved
 * from the offline advisory data, the first patched version its matched range
 * recorded, an upgrade path checked against the manifest's declared range, and
 * deterministic remediation text. Nothing here writes a file, runs a command or
 * applies a patch. Reports and the dashboard render the suggestion; a person or
 * their package manager decides what to do with it.
 *
 * Honesty rules:
 *
 * - No fixed version recorded is `fixedVersion: null` and a "No fixed version is
 *   available" sentence, never an invented version and never silence.
 * - A fixed version outside the declared range is a `pin`, not an `upgrade`.
 * - Development-only dependencies are marked `devOnly` and sorted below equally
 *   risky runtime findings through the shared risk model.
 * - Priority comes from `findingRisk` / rank ordering, not a second scoring
 *   vocabulary invented here.
 */

import type {
  FindingFix,
  FixRemediationClass,
  FixUpgradeStep,
} from '../contract/types.js';
import { findingRisk, rankFindings, type ScoringOptions } from '../scoring/risk.js';
import { severityRank, normaliseSeverity } from '../scanners/contract.js';
import { compareVersions, parseSemver } from './versions/index.js';
import type {
  DependencyFinding,
  DependencyFindingReachabilityState,
} from './types.js';

export type { FindingFix, FixRemediationClass, FixUpgradeStep };

/** An offline catalogue of versions available for one package, keyed by ecosystem:name or name. */
export type UpgradeCatalog = Readonly<Record<string, readonly string[]>>;

export interface FixResolutionOptions {
  /** Versions known to be available for a package, for intermediate upgrade hops. */
  availableVersions?: UpgradeCatalog;
  /** Reachability/exposure context passed to the shared risk model. */
  priority?: ScoringOptions;
}

export interface RemediationTemplateInput {
  remediationClass: FixRemediationClass;
  packageName: string;
  installedVersion: string;
  fixedVersion?: string | null;
  firstPatched?: string | null;
  declaredRange?: string | null;
  devOnly?: boolean;
  acceptanceReference?: string;
}

/**
 * Deterministic remediation templates, one per class.
 *
 * The same inputs produce the same sentence, byte for byte. Text is data: it is
 * rendered in a report or dashboard and never interpreted as a command.
 */
export function renderRemediation(input: RemediationTemplateInput): string {
  const name = input.packageName;
  const from = input.installedVersion;
  const fixed = input.fixedVersion ?? input.firstPatched ?? null;
  const range = input.declaredRange ?? null;
  const ref = input.acceptanceReference ?? `accept-risk:${name}@${from}`;
  switch (input.remediationClass) {
    case 'upgrade': {
      if (fixed === null) {
        return `Upgrade ${name} from ${from} once a fixed version is published.`;
      }
      const devNote = input.devOnly
        ? ' Development-only dependency: it is not shipped in the runtime artifact; upgrade it or remove it from the development manifest.'
        : '';
      return `Upgrade ${name} from ${from} to ${fixed} or later (first patched: ${fixed}).${devNote}`;
    }
    case 'pin':
      return range === null
        ? `Pin ${name} to ${fixed ?? 'a fixed version'} or later.`
        : `Declared range ${range} for ${name} does not admit ${fixed ?? 'a fixed version'}; update the range and pin ${name} to ${fixed ?? 'a fixed version'} or later.`;
    case 'remove':
      return `Remove the development-only dependency ${name}@${from}; no fixed version is available in the advisory data.`;
    case 'boundary_note':
      return `No fixed version is available in the advisory data for ${name}@${from}; treat the dependency boundary as vulnerable and track the advisory for a patched release.`;
    case 'accept_with_justification':
      return `Accept ${name}@${from} only with a written justification recorded against ${ref}.`;
  }
}

/** Lower-case version comparison that never throws: unorderable versions sort last. */
function compareSafe(
  ecosystem: DependencyFinding['package']['ecosystem'],
  left: string,
  right: string,
): number | null {
  try {
    return compareVersions(ecosystem, left, right);
  } catch {
    return null;
  }
}

function cleanTokens(spec: string): string[] {
  return spec
    .replace(/\s+/g, ' ')
    .replace(/(>=|<=|===|==|~=|~>|>|<|=|\^|~)\s+/g, '$1')
    .replace(/,/g, ' ')
    .split(' ')
    .map((token) => token.trim())
    .filter((token) => token.length > 0);
}

function numericPrefix(version: string): number[] | null {
  const cleaned = version.trim().replace(/^[vV=]+/, '');
  const core = cleaned.split(/[-+]/)[0] ?? '';
  const parts = core.split('.');
  if (parts.length === 0 || parts.length > 3) return null;
  const numbers: number[] = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    numbers.push(Number(part));
  }
  return numbers;
}

function padded(numbers: readonly number[]): [number, number, number] {
  return [numbers[0] ?? 0, numbers[1] ?? 0, numbers[2] ?? 0];
}

function versionOf(parts: readonly number[]): string {
  return parts.join('.');
}

/**
 * The inclusive lower and exclusive upper bound an npm-style operator means.
 * `null` means the operator is not a range or the specifier cannot be parsed,
 * so the caller treats it as not admitted rather than guessing.
 */
function boundsFor(
  token: string,
): { lower?: { value: string; inclusive: boolean }; upper?: { value: string; inclusive: boolean } } | null {
  const part = token.trim();
  if (part === '' || part === '*' || part.toLowerCase() === 'x' || part.toLowerCase() === 'latest') {
    return {};
  }

  const xRange = /^[vV]?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?$/.exec(part);
  const xMinor = xRange?.[2];
  const xPatch = xRange?.[3];
  if (xRange && (xMinor === 'x' || xMinor === 'X' || xMinor === '*' || xPatch === 'x' || xPatch === 'X' || xPatch === '*')) {
    const firstX = xMinor && /^[xX*]$/.test(xMinor) ? 1 : 2;
    const majorPart = Number(xRange[1]);
    const minorPart = firstX === 1 ? 0 : Number(xMinor);
    const base = [majorPart, minorPart, 0];
    if (firstX === 1) return { lower: { value: versionOf(base), inclusive: true }, upper: { value: `${majorPart + 1}.0.0`, inclusive: false } };
    return { lower: { value: versionOf(base), inclusive: true }, upper: { value: `${majorPart}.${minorPart + 1}.0`, inclusive: false } };
  }

  if (part.startsWith('^') || part.startsWith('~=') || part.startsWith('~>') || part.startsWith('~')) {
    const operator = part.startsWith('~=') ? '~=' : part.startsWith('~>') ? '~>' : part[0];
    const rest = part.slice(operator === '~=' || operator === '~>' ? 2 : 1).replace(/^[vV]/, '');
    const numbers = numericPrefix(rest);
    if (!numbers) return null;
    const [major, minor, patch] = padded(numbers);
    if (operator === '^') {
      if (major > 0) return { lower: { value: `${major}.${minor}.${patch}`, inclusive: true }, upper: { value: `${major + 1}.0.0`, inclusive: false } };
      if (numbers.length > 1 && minor > 0) {
        return { lower: { value: `0.${minor}.${patch}`, inclusive: true }, upper: { value: `0.${minor + 1}.0`, inclusive: false } };
      }
      if (numbers.length > 2 && patch > 0) {
        return { lower: { value: `0.0.${patch}`, inclusive: true }, upper: { value: `0.0.${patch + 1}`, inclusive: false } };
      }
      if (numbers.length === 2) return { lower: { value: `0.${minor}.${patch}`, inclusive: true }, upper: { value: `0.${minor + 1}.0`, inclusive: false } };
      return { lower: { value: `0.0.${patch}`, inclusive: true }, upper: { value: '0.0.1', inclusive: false } };
    }
    if (operator === '~' || operator === '~>' || operator === '~=') {
      if (operator === '~=') {
        // PEP 440 compatible release: ~=1.4.2 means >=1.4.2, ==1.4.*.
        if (numbers.length < 2) return null;
        const upper = [...numbers];
        upper[upper.length - 2] = (upper[upper.length - 2] ?? 0) + 1;
        upper[upper.length - 1] = 0;
        return { lower: { value: rest, inclusive: true }, upper: { value: upper.join('.'), inclusive: false } };
      }
      if (numbers.length >= 2) {
        return { lower: { value: `${major}.${minor}.${patch}`, inclusive: true }, upper: { value: `${major}.${minor + 1}.0`, inclusive: false } };
      }
      return { lower: { value: `${major}.0.0`, inclusive: true }, upper: { value: `${major + 1}.0.0`, inclusive: false } };
    }
  }

  const prefixed = /^(>=|<=|===|==|>|<|=)?\s*(.+)$/.exec(part);
  if (!prefixed) return null;
  const op = prefixed[1] ?? '=';
  const raw = (prefixed[2] ?? '').trim();
  if (raw === '' || !numericPrefix(raw)) return null;
  if (op === '>=') return { lower: { value: raw, inclusive: true } };
  if (op === '>') return { lower: { value: raw, inclusive: false } };
  if (op === '<=') return { upper: { value: raw, inclusive: true } };
  if (op === '<') return { upper: { value: raw, inclusive: false } };
  return { lower: { value: raw, inclusive: true }, upper: { value: raw, inclusive: true } };
}

/**
 * Whether a version satisfies an offline manifest range.
 *
 * Supports the npm/Cargo/PyPI range operators the adapters actually see:
 * exact, `=`, `==`, `>=`, `<=`, `>`, `<`, `^`, `~`, `~=`, `~>`, `x`/`*`
 * wildcards, hyphen ranges, comma/space AND and `||` OR. An unparseable range
 * returns false; it never silently admits a version it could not check.
 */
export function satisfiesRange(
  ecosystem: DependencyFinding['package']['ecosystem'],
  version: string,
  specifier: string | null | undefined,
): boolean {
  if (specifier === null || specifier === undefined) return true;
  const spec = specifier.trim();
  if (spec === '' || spec === '*') return true;
  const alternatives = spec.split('||').map((part) => part.trim()).filter((part) => part.length > 0);
  if (alternatives.length === 0) return true;
  for (const alternative of alternatives) {
    const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(alternative);
    const comparators = hyphen
      ? [`>=${hyphen[1]}`, `<=${hyphen[2]}`]
      : cleanTokens(alternative);
    if (comparators.length === 0) return true;
    let ok = true;
    for (const token of comparators) {
      const bounds = boundsFor(token);
      if (!bounds) {
        ok = false;
        break;
      }
      if (bounds.lower) {
        const cmp = compareSafe(ecosystem, version, bounds.lower.value);
        if (cmp === null || (bounds.lower.inclusive ? cmp < 0 : cmp <= 0)) {
          ok = false;
          break;
        }
      }
      if (bounds.upper) {
        const cmp = compareSafe(ecosystem, version, bounds.upper.value);
        if (cmp === null || (bounds.upper.inclusive ? cmp > 0 : cmp >= 0)) {
          ok = false;
          break;
        }
      }
    }
    if (ok) return true;
  }
  return false;
}

function deltaBetween(
  ecosystem: DependencyFinding['package']['ecosystem'],
  from: string,
  to: string,
): FixUpgradeStep['delta'] {
  const left = parseSemver(from);
  const right = parseSemver(to);
  if (!left || !right) {
    const cmp = compareSafe(ecosystem, from, to);
    return cmp === null ? 'unknown' : 'patch';
  }
  if (left.major !== right.major) return 'major';
  if (left.minor !== right.minor) return 'minor';
  return 'patch';
}

function catalogFor(
  catalog: UpgradeCatalog | undefined,
  ecosystem: DependencyFinding['package']['ecosystem'],
  name: string,
): readonly string[] {
  if (!catalog) return [];
  return catalog[`${ecosystem}:${name}`] ?? catalog[name] ?? [];
}

/** The lowest version in the advisory data strictly above the installed one. */
export function resolveFixedVersion(finding: DependencyFinding): string | null {
  const ecosystem = finding.package.ecosystem;
  const installed = finding.package.version;
  const candidates = new Set<string>();
  for (const version of finding.fixedIn) candidates.add(version);
  for (const range of finding.matchedRanges) for (const version of range.fixed) candidates.add(version);
  const usable: string[] = [];
  for (const candidate of candidates) {
    const cmp = compareSafe(ecosystem, candidate, installed);
    if (cmp !== null && cmp > 0) usable.push(candidate);
  }
  usable.sort((left, right) => (compareSafe(ecosystem, left, right) ?? 0));
  return usable[0] ?? null;
}

function buildUpgradePath(
  finding: DependencyFinding,
  fixedVersion: string,
  options: FixResolutionOptions,
): FixUpgradeStep[] {
  const ecosystem = finding.package.ecosystem;
  const installed = finding.package.version;
  const declaredRange = finding.declaredRange ?? null;
  const intermediates = new Set<string>();
  for (const candidate of catalogFor(options.availableVersions, ecosystem, finding.package.name)) {
    const aboveCurrent = compareSafe(ecosystem, candidate, installed);
    const atOrBelowFixed = compareSafe(ecosystem, candidate, fixedVersion);
    if (aboveCurrent !== null && aboveCurrent > 0 && atOrBelowFixed !== null && atOrBelowFixed <= 0) {
      intermediates.add(candidate);
    }
  }
  intermediates.add(fixedVersion);
  const ordered = [...intermediates].sort((left, right) => compareSafe(ecosystem, left, right) ?? 0);
  const chain = [installed, ...ordered];
  const steps: FixUpgradeStep[] = [];
  for (let index = 0; index < chain.length - 1; index += 1) {
    const from = chain[index] as string;
    const to = chain[index + 1] as string;
    steps.push({
      from,
      to,
      delta: deltaBetween(ecosystem, from, to),
      satisfiesDeclaredRange: declaredRange === null ? null : satisfiesRange(ecosystem, to, declaredRange),
    });
  }
  return steps;
}

/** Deterministic baseline/acceptance reference for one finding. */
export function acceptanceReferenceFor(finding: DependencyFinding): string {
  return `accept-risk:${finding.package.purl}:${finding.id}`;
}

function findingReachabilityState(finding: DependencyFinding): DependencyFindingReachabilityState {
  const reachability = finding.reachability;
  if (typeof reachability === 'string') return reachability;
  if (reachability && typeof reachability === 'object') return reachability.state;
  return 'present';
}

function riskPriorityFor(finding: DependencyFinding, options: FixResolutionOptions): FindingFix['priority'] {
  const reachability = findingReachabilityState(finding);
  const scoring = findingRisk(
    {
      severity: finding.severity,
      tool: 'dependencies',
      title: `${finding.package.name}@${finding.package.version}: ${finding.summary || finding.id}`,
      ruleId: finding.id,
      metadata: { risk: { state: reachability } },
    },
    options.priority,
  );
  return { score: scoring.score, sla: scoring.sla, reachability };
}

/**
 * Resolve the structured fix suggestion for one finding.
 *
 * Pure: it reads the finding's matched advisory data and the optional offline
 * version catalogue, and never executes anything.
 */
export function resolveFindingFix(
  finding: DependencyFinding,
  options: FixResolutionOptions = {},
): FindingFix {
  const fixedVersion = resolveFixedVersion(finding);
  const firstPatched = fixedVersion;
  const declaredRange = finding.declaredRange ?? null;
  const satisfiesDeclaredRange =
    fixedVersion !== null && declaredRange !== null
      ? satisfiesRange(finding.package.ecosystem, fixedVersion, declaredRange)
      : null;
  const scope = finding.scope ?? 'runtime';
  const devOnly = scope === 'development';
  const direct = finding.direct ?? false;
  let remediationClass: FixRemediationClass;
  if (fixedVersion !== null) {
    remediationClass = satisfiesDeclaredRange === false ? 'pin' : 'upgrade';
  } else {
    remediationClass = devOnly ? 'remove' : 'boundary_note';
  }
  const acceptanceReference = acceptanceReferenceFor(finding);
  const upgradePath =
    fixedVersion === null ? [] : buildUpgradePath(finding, fixedVersion, options);
  const remediation = renderRemediation({
    remediationClass,
    packageName: finding.package.name,
    installedVersion: finding.package.version,
    fixedVersion,
    firstPatched,
    declaredRange,
    devOnly,
    acceptanceReference,
  });
  return {
    remediationClass,
    fixedVersion,
    firstPatched,
    upgradePath,
    remediation,
    acceptanceReference,
    scope,
    devOnly,
    direct,
    declaredRange,
    satisfiesDeclaredRange,
    priority: riskPriorityFor(finding, options),
  };
}

/**
 * Resolve fixes for every finding and order them so exploitable findings (and
 * otherwise riskier ones) come first, using the shared risk model.
 */
export function attachFixSuggestions(
  findings: readonly DependencyFinding[],
  options: FixResolutionOptions = {},
): DependencyFinding[] {
  const attached = findings.map((finding) => ({ ...finding, fix: resolveFindingFix(finding, options) }));
  return prioritiseFindings(attached, options);
}

/**
 * Order findings by the decomposed risk model. Exploitable findings carry a
 * higher reachability factor than present ones, so their suggestions sort
 * first; ties are broken deterministically by severity, fix availability and id.
 */
export function prioritiseFindings(
  findings: readonly DependencyFinding[],
  options: FixResolutionOptions = {},
): DependencyFinding[] {
  type Ranked = {
    entry: DependencyFinding;
    score: number;
    severity: DependencyFinding['severity'];
    tool: string;
    title: string;
    ruleId: string;
    metadata?: Record<string, unknown>;
  };
  const withRisk: Ranked[] = findings.map((finding) => {
    const reachability = findingReachabilityState(finding);
    const risk = findingRisk(
      {
        severity: finding.severity,
        tool: 'dependencies',
        title: `${finding.package.name}@${finding.package.version}: ${finding.summary || finding.id}`,
        ruleId: finding.id,
        metadata: { risk: { state: reachability } },
      },
      options.priority,
    );
    const fix = finding.fix
      ? {
          ...finding.fix,
          priority: { score: risk.score, sla: risk.sla, reachability },
        }
      : finding.fix;
    return {
      entry: fix ? { ...finding, fix } : finding,
      score: risk.score,
      severity: finding.severity,
      tool: 'dependencies',
      title: `${finding.package.name}@${finding.package.version}: ${finding.summary || finding.id}`,
      ruleId: finding.id,
      metadata: { risk: { state: reachability } },
    };
  });

  // Reuse the shared ranking for ordering vocabulary, then apply deterministic
  // tie-breakers that do not override the risk score.
  const ranked = rankFindings<Ranked>(withRisk, options.priority);
  return ranked.map((entry) => entry.entry).sort((left, right) => {
    const leftScore = left.fix?.priority?.score ?? 0;
    const rightScore = right.fix?.priority?.score ?? 0;
    if (leftScore !== rightScore) return rightScore - leftScore;
    const bySeverity = severityRank(normaliseSeverity(right.severity)) - severityRank(normaliseSeverity(left.severity));
    if (bySeverity !== 0) return bySeverity;
    const leftDev = left.fix?.devOnly ? 1 : 0;
    const rightDev = right.fix?.devOnly ? 1 : 0;
    if (leftDev !== rightDev) return leftDev - rightDev;
    const leftFixable = left.fix?.fixedVersion ? 0 : 1;
    const rightFixable = right.fix?.fixedVersion ? 0 : 1;
    if (leftFixable !== rightFixable) return leftFixable - rightFixable;
    return `${left.package.purl}:${left.id}`.localeCompare(`${right.package.purl}:${right.id}`);
  });
}
