/**
 * CSAF 2.0 VEX attestations — the TypeScript face of the Rust engine.
 *
 * `crates/dtrack-rs` decides what a statement means, how the BLAKE3 digest is computed and how
 * the ed25519 signature is made; this module only moves typed values across the boundary and
 * reports the engine's absence honestly. When the native addon is not built, every function here
 * throws `VexEngineUnavailableError` naming the missing file and the build command.
 */
import { loadVexAddon, type NativeVexAddon, requireVexAddon } from './native.js';
import type {
  CsafVexAttestation,
  VexAttestationInput,
  VexEngineStatus,
  VexVerification,
} from './types.js';

export { VexEngineUnavailableError, VEX_ENGINE_UNAVAILABLE } from './native.js';
export type * from './types.js';
export { readVexDocument, VexDocumentError, type VexReading, type VexStatement, type VexStatus } from './consume.js';
export {
  vexFromContract,
  serializeVexDocument,
  EmptyVexError,
  OPENVEX_CONTEXT,
  VEX_FORMATS,
  isVexFormat,
  type EmitVexOptions,
  type OpenVexDocument,
  type OpenVexStatement,
  type VexFormat,
} from './emit.js';
export {
  vexToCycloneDx,
  serializeCycloneDxVex,
  CYCLONEDX_VEX_SPEC_VERSION,
  type CycloneDxAnalysis,
  type CycloneDxVexDocument,
  type CycloneDxVulnerability,
} from './cyclonedx.js';

/** Report whether the native engine can be loaded, and if not, exactly what is missing. */
export function probeVexEngine(): VexEngineStatus {
  return loadVexAddon();
}

export function isVexEngineAvailable(): boolean {
  return loadVexAddon().available;
}

/**
 * Turn findings into a signed CSAF 2.0 VEX attestation.
 *
 * Throws `VexEngineUnavailableError` when the addon is not built rather than handing back an
 * unsigned or empty document; the engine itself refuses empty findings and empty identifiers,
 * because a signed document that asserts nothing is worse than no document.
 */
export function generateVexAttestation(input: VexAttestationInput): CsafVexAttestation {
  const addon: NativeVexAddon = requireVexAddon();
  return JSON.parse(addon.generateVex(JSON.stringify(input))) as CsafVexAttestation;
}

/**
 * Verify the BLAKE3 digest and ed25519 signature of a document, as an object or as the exact
 * JSON text that was stored or transmitted. A tampered document verifies `false` with a reason.
 */
export function verifyVexAttestation(document: CsafVexAttestation | string): VexVerification {
  const addon = requireVexAddon();
  const text = typeof document === 'string' ? document : JSON.stringify(document);
  return JSON.parse(addon.verifyVex(text)) as VexVerification;
}

/** The text form to store, transmit, or hand back to `verifyVexAttestation`. */
export function serializeVexAttestation(document: CsafVexAttestation): string {
  return JSON.stringify(document);
}
