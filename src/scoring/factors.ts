/**
 * The factors of a finding's risk, and where each number came from.
 *
 *   risk = base × reachability × exposure × exploitability × asset value
 *
 * Every factor says whether its value was measured (a scanner, a code graph, a
 * deployment manifest, an exploit feed), configured (the owner said so, such as
 * asset value), or assumed (nobody measured it). An assumed factor is 0.5, the
 * midpoint: uncertainty must not read as safety, and an assumption must not read
 * as a measurement. A measured factor is never 0 — "unreachable" and "no
 * deployment found" are priced at 0.1 — because a zero product cannot be
 * decomposed back into the factor that zeroed it.
 */

export type Provenance = 'measured' | 'configured' | 'assumed';

/** The measurement behind a value. `unknown` is the assumed default and nothing else. */
export type FactorSource =
  | 'cvss'
  | 'adapter-severity'
  | 'proof'
  | 'graph'
  | 'scanner'
  | 'deployment'
  | 'kev'
  | 'epss'
  | 'exploit-feed'
  | 'nvd'
  | 'asset-inventory'
  | 'operator'
  | 'unknown';

export interface Factor {
  value: number;
  provenance: Provenance;
  source: FactorSource;
  /** What produced the value, when a document or a proof did. */
  evidence?: string;
}

/** Finding state from the data contract; reachability follows it. */
export type RiskState =
  | 'exploitable'
  | 'reachable'
  | 'present'
  | 'unreachable'
  | 'not_applicable'
  | 'unknown';

export type FactorName = 'reachability' | 'exposure' | 'exploitability' | 'assetValue' | 'base';

/** The unknown default every unmeasured factor takes. */
export const UNKNOWN_FACTOR = 0.5;

/** Lowest value a measured factor takes, so no product can be zeroed by one. */
export const FACTOR_FLOOR = 0.1;

/**
 * Base-score cut points for the class conditions, at the same boundaries
 * `normaliseSeverity` uses: 7 starts the high band, 4 the medium one, and
 * anything under 2 is informational rather than a vulnerability to schedule.
 */
export const HIGH_BASE = 7;
export const MEDIUM_BASE = 4;
export const INFORMATIONAL_BASE = 2;

type Band = Omit<Factor, 'evidence'>;

/** Reachability: can an attacker get to the code at all. */
export const REACHABILITY_BANDS: Record<string, Band> = {
  exploitable: { value: 1.0, provenance: 'measured', source: 'proof' },
  reachable: { value: 0.8, provenance: 'measured', source: 'graph' },
  present: { value: 0.4, provenance: 'measured', source: 'scanner' },
  unreachable: { value: 0.1, provenance: 'measured', source: 'graph' },
  unknown: { value: UNKNOWN_FACTOR, provenance: 'assumed', source: 'unknown' },
};

/** Exposure: is the code where an attacker can talk to it. */
export const EXPOSURE_BANDS: Record<string, Band> = {
  internet: { value: 1.0, provenance: 'measured', source: 'deployment' },
  authenticated: { value: 0.7, provenance: 'measured', source: 'deployment' },
  internal: { value: 0.4, provenance: 'measured', source: 'deployment' },
  unexposed: { value: 0.1, provenance: 'measured', source: 'deployment' },
  unknown: { value: UNKNOWN_FACTOR, provenance: 'assumed', source: 'unknown' },
};

/** Exploitability: is exploitation known, published or demonstrated. */
export const EXPLOITABILITY_BANDS: Record<string, Band> = {
  kev: { value: 1.0, provenance: 'measured', source: 'kev' },
  epss: { value: 0.8, provenance: 'measured', source: 'epss' },
  public: { value: 0.5, provenance: 'measured', source: 'exploit-feed' },
  none: { value: 0.3, provenance: 'measured', source: 'exploit-feed' },
  unknown: { value: UNKNOWN_FACTOR, provenance: 'assumed', source: 'unknown' },
};

/** Asset value: what the owner says the thing is worth. */
export const ASSET_VALUE_BANDS: Record<string, Band> = {
  production: { value: 1.0, provenance: 'configured', source: 'asset-inventory' },
  staging: { value: 0.4, provenance: 'configured', source: 'asset-inventory' },
  scratch: { value: 0.1, provenance: 'configured', source: 'asset-inventory' },
  unknown: { value: UNKNOWN_FACTOR, provenance: 'assumed', source: 'unknown' },
};

/**
 * Representative base score for each normalised severity, using the same cut
 * points `normaliseSeverity` uses for numeric scores (≥9 critical, ≥7 high,
 * ≥4 medium, >0 low).
 */
export const BASE_BANDS: Record<'critical' | 'high' | 'medium' | 'low' | 'info', number> = {
  critical: 9.5,
  high: 7.5,
  medium: 5.5,
  low: 2.5,
  info: 0.5,
};

/** A value a caller may declare: a band name, a bare number, or an explicit factor. */
export type FactorInput = string | number | { value: number; source?: FactorSource; evidence?: string };

/**
 * Context a caller may declare for one finding, read from `metadata.risk`.
 *
 * A band name carries its own provenance (`reachable` is a graph measurement,
 * `production` a configured asset value). A bare number is a value the caller
 * declared, which is what an operator writing a scan config means.
 */
export interface RiskContext {
  /** Finding state; `not_applicable` moves the finding to the excluded class. */
  state?: RiskState;
  /** Which deployed service this finding belongs to, for exposure lookup. */
  service?: string;
  base?: FactorInput;
  reachability?: FactorInput;
  exposure?: FactorInput;
  exploitability?: FactorInput;
  assetValue?: FactorInput;
  /** Why a factor holds its value, per factor. */
  evidence?: Partial<Record<FactorName, string>>;
}

/** The assumed factor every unmeasured value falls back to. */
export function assumedFactor(): Factor {
  return { value: UNKNOWN_FACTOR, provenance: 'assumed', source: 'unknown' };
}

/**
 * Resolves one declared factor against its band table.
 *
 * An unrecognised band name becomes the assumed default rather than a guess, and
 * every value is clamped so no factor can be zero or above one.
 */
export function resolveFactor(input: FactorInput | undefined, bands: Record<string, Band>): Factor {
  if (input === undefined || input === null) return assumedFactor();

  if (typeof input === 'string') {
    const key = input.trim().toLowerCase();
    const band = Object.hasOwn(bands, key) ? bands[key] : undefined;
    return band ? { ...band } : assumedFactor();
  }

  if (typeof input === 'number') {
    return { value: clampFactor(input), provenance: 'configured', source: 'operator' };
  }

  if (typeof input.value === 'number' && Number.isFinite(input.value)) {
    const source = input.source ?? 'operator';
    return {
      value: clampFactor(input.value),
      provenance: source === 'unknown' ? 'assumed' : source === 'asset-inventory' ? 'configured' : 'measured',
      source,
      ...(input.evidence ? { evidence: input.evidence } : {}),
    };
  }

  return assumedFactor();
}

/** Clamps a factor into 0.1..1, or returns the assumed default when not a number. */
export function clampFactor(value: number): number {
  if (!Number.isFinite(value)) return UNKNOWN_FACTOR;
  return Math.min(1, Math.max(FACTOR_FLOOR, value));
}

/** Clamps a base score into 0.1..10. */
export function clampBase(value: number): number {
  if (!Number.isFinite(value)) return BASE_BANDS.info;
  return Math.min(10, Math.max(FACTOR_FLOOR, value));
}

/** The unreachable/present/... band name a finding state implies, when it implies one. */
export function stateToReachability(state: RiskState): string | undefined {
  switch (state) {
    case 'exploitable':
    case 'reachable':
    case 'present':
    case 'unreachable':
      return state;
    default:
      return undefined;
  }
}

/** Reads `metadata.risk`, ignoring anything that is not a plain object. */
export function readRiskContext(metadata: Record<string, unknown> | undefined): RiskContext {
  const raw = metadata?.['risk'];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  return raw as RiskContext;
}
