/**
 * Sector profiles: what changes between one knowledge graph and the next.
 *
 * The record shape is the same in every sector — identity, licence bytes,
 * language census, standards touched, trust boundary, failure consequence, each
 * with its basis. What differs is the vocabulary: which layers exist, which
 * boundaries an operator's stack has, and which impact classes a finding can
 * carry. Those vocabularies live here, so one loader serves both graphs and a
 * record from the wrong sector is refused rather than read leniently.
 */

export type Sector = 'energy' | 'banking';

export interface SectorProfile {
  sector: Sector;
  /** `arniko.<sector>-repo/1`. A record whose schema is another sector's is refused. */
  recordSchema: string;
  corpusSchema: string;
  annotationSchema: string;
  annotationSchemaUrl: string;
  /** The rule set's version. A change to any rule moves this string. */
  rulesVersion: string;
  /** Environment variable the CLI reads when `--graph` is absent. */
  envVar: string;
  /** Layers a record may name. */
  layers: readonly string[];
  /** Boundaries a record may name. */
  boundaries: readonly string[];
  /** Values `operator_deployed` may take. */
  deployments: readonly string[];
}

export const ENERGY_LAYERS = [
  'ot-control',
  'grid-analysis',
  'markets-operations',
  'metering-customer',
  'renewables-storage',
  'building-facilities',
  'telemetry-integration',
] as const;

export const ENERGY_BOUNDARIES = [
  'field-device-to-control',
  'control-to-supervisory',
  'inside-ot',
  'ot-to-it',
  'corporate-to-cloud',
  'vendor-supply-chain',
  'unknown',
] as const;

export const BANKING_LAYERS = [
  'payments-rails',
  'core-banking',
  'card-issuing',
  'trading-markets',
  'financial-messaging',
  'open-banking',
  'risk-and-compliance',
] as const;

/**
 * Where a component sits in a bank's estate. Each boundary names the link the
 * component joins, because that link is what a compromise crosses.
 */
export const BANKING_BOUNDARIES = [
  'cardholder-data-environment',
  'authorisation-path',
  'clearing-and-settlement',
  'core-ledger',
  'market-connectivity',
  'interbank-messaging',
  'open-banking-edge',
  'inside-bank',
  'vendor-supply-chain',
  'unknown',
] as const;

export const DEPLOYMENTS = ['documented', 'likely', 'no', 'unknown'] as const;

export const ENERGY_PROFILE: SectorProfile = {
  sector: 'energy',
  recordSchema: 'arniko.energy-repo/1',
  corpusSchema: 'arniko.energy-corpus/1',
  annotationSchema: 'arniko.energy/1',
  annotationSchemaUrl: 'urn:arniko:energy:1',
  rulesVersion: 'rama/1',
  envVar: 'ARNIKO_ENERGY_GRAPH',
  layers: ENERGY_LAYERS,
  boundaries: ENERGY_BOUNDARIES,
  deployments: DEPLOYMENTS,
};

export const BANKING_PROFILE: SectorProfile = {
  sector: 'banking',
  recordSchema: 'arniko.banking-repo/1',
  corpusSchema: 'arniko.banking-corpus/1',
  annotationSchema: 'arniko.banking/1',
  annotationSchemaUrl: 'urn:arniko:banking:1',
  rulesVersion: 'brama/1',
  envVar: 'ARNIKO_BANKING_GRAPH',
  layers: BANKING_LAYERS,
  boundaries: BANKING_BOUNDARIES,
  deployments: DEPLOYMENTS,
};

export const PROFILES: Record<Sector, SectorProfile> = {
  energy: ENERGY_PROFILE,
  banking: BANKING_PROFILE,
};

/** The profile a record schema belongs to, or null when no sector claims it. */
export function profileForSchema(schema: string): SectorProfile | null {
  for (const profile of Object.values(PROFILES)) {
    if (profile.recordSchema === schema) return profile;
  }
  return null;
}
