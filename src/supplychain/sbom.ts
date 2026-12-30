/**
 * The project's own SBOM.
 *
 * It reuses the product's inventory and CycloneDX emitter on this repository
 * rather than a second generator, so the SBOM Arniko ships about itself is
 * produced by the code it ships. The only input the emitter takes from the
 * clock is `metadata.timestamp`; this wrapper makes that input explicit and
 * reproducible: `SOURCE_DATE_EPOCH` when set, otherwise the Unix epoch. Two
 * runs of the same tree therefore write byte-identical documents.
 *
 * The document is validated structurally before it is written. The validator
 * checks the fields a consumer reads (format, spec version, serial, root
 * component, unique refs, resolvable dependency edges, well-formed hashes), not
 * the whole CycloneDX schema, which the test suite checks against the official
 * schema as well.
 */

import {
  buildInventory,
  renderCycloneDx,
} from '../compliance/sbom/index.js';
import type { CycloneDxDocument, SbomComponent } from '../compliance/sbom/emit-cyclonedx.js';

/** 1970-01-01T00:00:00Z. A timestamp that says "not from the clock" on purpose. */
export const DEFAULT_SBOM_TIMESTAMP = new Date(0);

export interface SelfSbomOptions {
  root: string;
  /** The only clock field. Defaults to `SOURCE_DATE_EPOCH`, then the epoch. */
  timestamp?: Date;
  toolVersion?: string;
}

export function timestampFromEnv(env: NodeJS.ProcessEnv = process.env): Date | null {
  const raw = env.SOURCE_DATE_EPOCH?.trim();
  if (!raw) return null;
  if (!/^\d+$/.test(raw)) throw new Error(`SOURCE_DATE_EPOCH must be whole seconds, got ${JSON.stringify(raw)}`);
  const seconds = Number(raw);
  if (!Number.isSafeInteger(seconds)) {
    throw new Error(`SOURCE_DATE_EPOCH is outside the safe integer range, got ${JSON.stringify(raw)}`);
  }
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`SOURCE_DATE_EPOCH does not name a valid date, got ${JSON.stringify(raw)}`);
  }
  return date;
}

export async function generateSelfSbom(options: SelfSbomOptions): Promise<CycloneDxDocument> {
  const timestamp = options.timestamp ?? timestampFromEnv() ?? DEFAULT_SBOM_TIMESTAMP;
  const inventory = await buildInventory({ root: options.root, timestamp, toolVersion: options.toolVersion });
  return renderCycloneDx(inventory, { timestamp, toolVersion: options.toolVersion });
}

export function serialiseSbom(document: CycloneDxDocument): string {
  return `${JSON.stringify(document, null, 2)}\n`;
}

export interface SbomValidation {
  ok: boolean;
  errors: string[];
}

/**
 * The structure a consumer of this document relies on.
 *
 * `value` is `unknown` on purpose: the first caller is a release script reading
 * a file back, and a validator that only accepts its own output is not a check.
 */
export function validateSbomStructure(value: unknown): SbomValidation {
  const errors: string[] = [];
  const document = value as Partial<CycloneDxDocument> | null;
  if (typeof document !== 'object' || document === null || Array.isArray(document)) {
    return { ok: false, errors: ['the document is not a JSON object'] };
  }
  if (document.bomFormat !== 'CycloneDX') errors.push('bomFormat must be "CycloneDX"');
  if (document.specVersion !== '1.6') errors.push('specVersion must be "1.6"');
  if (document.version !== 1) errors.push('version must be 1');
  if (typeof document.serialNumber !== 'string' || !/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(document.serialNumber)) {
    errors.push('serialNumber must be a version-5 urn:uuid');
  }

  const metadata = document.metadata;
  if (!metadata || typeof metadata.timestamp !== 'string' || Number.isNaN(Date.parse(metadata.timestamp))) {
    errors.push('metadata.timestamp must be an ISO date');
  }
  if (!metadata?.tools?.components?.[0]?.name || !metadata.tools.components[0].version) {
    errors.push('metadata.tools must name the generator and its version');
  }
  const root = metadata?.component;
  if (!root?.name || !root.version || !root['bom-ref']) {
    errors.push('metadata.component must have a name, a version and a bom-ref');
  }

  if (!Array.isArray(document.components) || document.components.length === 0) {
    errors.push('components must be a non-empty array');
  }
  const refs = new Set<string>();
  if (root?.['bom-ref']) refs.add(root['bom-ref']);
  const components = Array.isArray(document.components) ? document.components : [];
  for (const [index, value] of components.entries()) {
    const where = `components[${index}]`;
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      errors.push(`${where} must be an object`);
      continue;
    }
    const component = value as Partial<SbomComponent> & Record<string, unknown>;
    if (component.type !== 'library') errors.push(`${where}.type must be "library"`);
    if (!component.name) errors.push(`${where}.name is required`);
    if (!component.version) errors.push(`${where}.version is required`);
    if (!component.purl || typeof component.purl !== 'string' || !component.purl.startsWith('pkg:')) errors.push(`${where}.purl must start with pkg:`);
    if (!component['bom-ref']) errors.push(`${where}.bom-ref is required`);
    if (typeof component['bom-ref'] === 'string' && component['bom-ref']) {
      if (refs.has(component['bom-ref'])) errors.push(`${where}.bom-ref repeats ${component['bom-ref']}`);
      refs.add(component['bom-ref']);
    }
    const hashes = component.hashes;
    if (hashes !== undefined && hashes !== null) {
      if (!Array.isArray(hashes)) {
        errors.push(`${where}.hashes must be an array`);
      } else {
        for (const hash of hashes) {
          if (!hash || typeof hash !== 'object' || Array.isArray(hash)) {
            errors.push(`${where} has a hash that is not an object`);
            continue;
          }
          if (!['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'].includes(hash.alg)) errors.push(`${where} has an unsupported hash ${hash.alg}`);
          if (typeof hash.content !== 'string' || !/^[0-9a-f]+$/i.test(hash.content)) errors.push(`${where} has a non-hex ${hash.alg} digest`);
        }
      }
    }
  }

  if (!Array.isArray(document.dependencies) || document.dependencies.length === 0) {
    errors.push('dependencies must be a non-empty array');
  }
  const seenDependencies = new Set<string>();
  const dependencies = Array.isArray(document.dependencies) ? document.dependencies : [];
  for (const [index, value] of dependencies.entries()) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      errors.push(`dependencies[${index}] must be an object`);
      continue;
    }
    const dependency = value as { ref?: unknown; dependsOn?: unknown } & Record<string, unknown>;
    const ref = dependency.ref;
    if (typeof ref !== 'string' || ref.length === 0) {
      errors.push(`dependencies[${index}].ref is required`);
      continue;
    }
    if (!refs.has(ref)) errors.push(`dependencies[${index}].ref ${ref} is not a component`);
    if (seenDependencies.has(ref)) errors.push(`dependencies[${index}].ref ${ref} repeats`);
    seenDependencies.add(ref);
    const dependsOn = dependency.dependsOn;
    if (dependsOn !== undefined && dependsOn !== null && !Array.isArray(dependsOn)) {
      errors.push(`dependencies[${index}].dependsOn must be an array`);
      continue;
    }
    for (const target of dependsOn ?? []) {
      if (typeof target !== 'string' || !refs.has(target)) errors.push(`dependencies[${index}] depends on ${target}, which is not a component`);
    }
  }

  return { ok: errors.length === 0, errors };
}

/** Components as a map for tests and release checks, keyed by bom-ref. */
export function componentsByRef(document: CycloneDxDocument): Map<string, SbomComponent> {
  return new Map(document.components.map((component) => [component['bom-ref'], component]));
}
