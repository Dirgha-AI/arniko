/**
 * Shapes of the CSAF 2.0 VEX engine, taken from `crates/dtrack-rs/src/lib.rs` and not invented
 * here. The signed document arrives with the crate's own serde field names (`project_name`,
 * `vex_statements`, …) because the signature covers those fields; the input type uses
 * `camelCase` because it is ours to define.
 */

/** Exploitability status, per CycloneDX VEX / OASIS CSAF 2.0 / BSI TR-03183-2. */
export type VexStatus = 'not_affected' | 'affected' | 'fixed' | 'under_investigation';

/** Machine-readable justification, required by BSI TR-03183-2 for `not_affected` and `fixed`. */
export type VexJustification =
  | 'code_not_reachable'
  | 'protected_by_compiler'
  | 'mitigated_by_lokahi_gate'
  | 'symbolic_ast_patch_applied';

/** SBOM wire standard the attested components came from. */
export type SbomDocumentFormat = 'CycloneDx1_6' | 'Spdx3_0';

/** One finding to turn into a VEX statement. */
export interface VexFindingInput {
  /** CVE, GHSA, or the scanner rule id when no CVE exists. */
  vulnerabilityId: string;
  cweId: string;
  /** Component PURL the statement is about. Falls back to the input's `projectPurl`. */
  productPurl?: string;
  /** Defaults to `under_investigation`: an unknown status must not be stated as `not_affected`. */
  status?: VexStatus;
  justification?: VexJustification;
  remediationDetail?: string;
}

/** One SBOM component to attest alongside the statements. */
export interface VexSbomComponentInput {
  name: string;
  /** Omit when the source states no version; the attestation records `unknown`. */
  version?: string;
  /** Omit when the source states no purl; the crate builds a `generic` purl. */
  purl?: string;
  /** Omit when the source states no licence; the attestation records `unknown`. */
  spdxLicense?: string;
}

export interface VexAttestationInput {
  projectName: string;
  projectVersion: string;
  /**
   * Seed the ed25519 signing key is derived from (`BLAKE3("dtrack-rs-cra-signer-v3.1:" + seed)`).
   * Required: a default seed would give every install the same signing identity.
   */
  signingSeed: string;
  /** PURL of the project itself, used by findings that have no component of their own. */
  projectPurl?: string;
  /** Defaults to `CycloneDx1_6`. */
  sbomFormat?: SbomDocumentFormat;
  components?: VexSbomComponentInput[];
  findings: VexFindingInput[];
}

export interface VexSbomComponent {
  name: string;
  version: string;
  purl: string;
  spdx_license: string;
}

/** What the attested component list states and what it does not. */
export interface VexSbomCoverage {
  components_total: number;
  components_with_known_version: number;
  components_with_unknown_version: number;
  components_with_known_licence: number;
  components_with_unknown_licence: number;
  unknown_version_components: string[];
  unknown_licence_components: string[];
  complete: boolean;
}

export interface VexStatement {
  vulnerability_id: string;
  cwe_id: string;
  product_purl: string;
  status: VexStatus;
  justification: VexJustification | null;
  remediation_detail: string;
}

/** A signed EU CRA / BSI TR-03183 CSAF 2.0 VEX attestation, exactly as the crate serializes it. */
export interface CsafVexAttestation {
  csaf_version: string;
  profile: string;
  project_name: string;
  project_version: string;
  sbom_format: SbomDocumentFormat;
  components: VexSbomComponent[];
  vex_statements: VexStatement[];
  /** Absent on documents signed before coverage was recorded. */
  coverage?: VexSbomCoverage;
  attestation_blake3: string;
  ed25519_pubkey_hex: string;
  ed25519_sig_hex: string;
}

export type VexVerification =
  | {
      valid: true;
      project_name: string;
      project_version: string;
      statement_count: number;
      ed25519_pubkey_hex: string;
    }
  | { valid: false; reason: string };

/** What the addon reports about itself, so a caller can say which engine build answered. */
export interface VexEngineInfo {
  engine: string;
  engine_version: string;
  addon_version: string;
  csaf_version: string;
  signature: string;
  digest: string;
}

export type VexEngineStatus =
  | { available: true; path: string; engine: VexEngineInfo }
  | { available: false; code: 'ARNIKO_VEX_ENGINE_UNAVAILABLE'; missing: string; reason: string; hint: string };
