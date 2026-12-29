/**
 * Infrastructure-as-code scanning: parse, graph, judge, account.
 *
 * The module is deliberately shaped like `src/graph/`: a parser layer that
 * produces structure, a resolver that turns references into edges, and a layer
 * that decides. A check never parses anything and a parser never decides
 * anything, so a new framework is a reader plus a YAML file. Seven frameworks
 * read today: Terraform HCL and state, Kubernetes, Dockerfile, CloudFormation,
 * the three clouds' authorization documents, ARM templates and Azure exports,
 * and Cloud Asset Inventory exports.
 *
 * What the scan says about itself matters as much as what it finds: every file
 * it read is counted, every file it could not read is named with the parser's
 * message, and a check whose operand is an unresolved expression reports
 * `unknown` rather than passing.
 */

import { fileURLToPath } from 'node:url';
import { loadChecks } from './checks.js';
import { loadProbes, PROBE_PACK_DIR, type Probe } from './probes.js';
import { scanIac } from './scan.js';
import type { IacFramework, IacScanResult } from './types.js';

export * from './types.js';
export { loadChecks } from './checks.js';
export { scanIac } from './scan.js';
export { attributeValues, runCheck } from './policy.js';
export { parseHcl, referencesIn, isUnresolved } from './hcl.js';
export { isPolicyDocument, parsePolicyDocument } from './iamPolicy.js';
export { isGcpPolicyDocument, isAzureRbacExport, parseGcpPolicyDocument, parseAzureRbacExport } from './cloudPolicy.js';
export { isArmTemplate, isAzureResourceExport, parseArmTemplate, parseAzureResourceExport } from './arm.js';
export { isGcpAssetExport, parseGcpAssetExport } from './gcpAsset.js';
export { parseTerraformState } from './tfstate.js';
export { providerServiceOf } from './probes.js';
export type { Probe } from './probes.js';
export type { CheckDefinition } from './policy.js';

/** The checks that ship with the product, relative to the package root. */
export const IAC_PACK_DIR = 'rules/iac';

export function iacPackDirectory(): string {
  return fileURLToPath(new URL(`../../${IAC_PACK_DIR}`, import.meta.url));
}

let cachedShippedProbes: Probe[] | null = null;

/** The shipped probe catalogue, and where it came from. Loaded once per process. */
export function shippedProbes(): Probe[] {
  cachedShippedProbes ??= loadProbes(fileURLToPath(new URL(`../../${PROBE_PACK_DIR}`, import.meta.url))).probes;
  return cachedShippedProbes;
}

let cachedShippedChecks: { checks: ReturnType<typeof loadChecks>['checks']; files: string[] } | null = null;

/** The shipped pack, and where it came from. Loaded once per process. */
export function shippedChecks(): { checks: ReturnType<typeof loadChecks>['checks']; files: string[] } {
  cachedShippedChecks ??= loadChecks(iacPackDirectory());
  return cachedShippedChecks;
}

export interface IacScanRequest {
  target: string;
  framework?: IacFramework;
  /** Overrides the shipped pack, so a test can run one check. */
  pack?: ReturnType<typeof loadChecks>;
  /** Overrides the shipped probe catalogue; an empty list asks no live question. */
  probes?: Probe[];
  /** Check ids this run skips. */
  excludeRules?: string[];
  /** Absolute files a target selection chose; when set, only these are read. */
  files?: string[];
}

export function scanInfrastructure(request: IacScanRequest): IacScanResult {
  const pack = request.pack ?? shippedChecks();
  return scanIac({
    target: request.target,
    checks: pack,
    probes: request.probes ?? shippedProbes(),
    ...(request.framework ? { framework: request.framework } : {}),
    ...(request.excludeRules ? { excludeRules: request.excludeRules } : {}),
    ...(request.files ? { files: request.files } : {}),
  });
}
