/**
 * Derive per-capability outcomes from the scanner rows and findings.
 *
 * Fail-closed rules:
 * - a capability with any failed contributor is `error`;
 * - a capability with any skipped contributor and no completed contributor is
 *   the skip's own finite status (`binary_missing`, `skipped_by_config`,
 *   `not_applicable`, `error`);
 * - a capability with both completed and skipped contributors is `findings`
 *   when a completed contributor found something, otherwise `partial` — never
 *   `ran_clean`;
 * - only all-completed contributors can be `ran_clean` (no findings) or
 *   `findings`;
 * - a requested scanner that maps to no capability is an `unsupported` row,
 *   never omitted, so `complete` cannot become true around it.
 */

import {
  CAPABILITY_DEFINITIONS,
  capabilitiesForScanner,
  type CapabilityId,
} from './registry.js';
import type {
  CapabilityCoverage,
  CapabilityStatus,
  FindingState,
  ScannerEntry,
} from '../contract/types.js';

export interface CapabilityDerivation {
  capabilities: CapabilityCoverage[];
  inScope: string[];
  complete: boolean;
  unverified: string[];
}

export interface CapabilityFinding {
  scanner: string;
  state?: FindingState;
}

const CLEAN_STATUSES: ReadonlySet<CapabilityStatus> = new Set(['ran_clean', 'findings']);

function statusForSkip(reason: ScannerEntry['skipReason']): CapabilityStatus {
  switch (reason) {
    case 'binary_missing':
      return 'binary_missing';
    case 'version_unsupported':
      return 'version_unsupported';
    case 'policy_excluded':
      return 'skipped_by_config';
    case 'unsupported_target':
      return 'not_applicable';
    case 'service_unavailable':
      return 'error';
    default:
      return 'skipped_by_config';
  }
}

function describeNonClean(scanners: ScannerEntry[]): string {
  return scanners
    .filter((scanner) => scanner.status !== 'completed')
    .map((scanner) => {
      const detail = scanner.reason ?? scanner.failureKind ?? scanner.skipReason ?? scanner.status;
      return `${scanner.id}: ${detail}`;
    })
    .join('; ');
}

export function deriveCapabilities(
  scanners: readonly ScannerEntry[],
  findings: readonly CapabilityFinding[],
): CapabilityDerivation {
  const byId = new Map(scanners.map((scanner) => [scanner.id, scanner]));
  const requested = [...byId.keys()].sort();
  const findingScanners = new Set(findings.map((finding) => finding.scanner));
  const capabilities: CapabilityCoverage[] = [];
  const mapped = new Set<string>();

  for (const definition of CAPABILITY_DEFINITIONS) {
    const contributors = requested.filter((id) => definition.scanners.includes(id));
    if (contributors.length === 0) continue;
    for (const id of contributors) mapped.add(id);

    const entries = contributors
      .map((id) => byId.get(id))
      .filter((entry): entry is ScannerEntry => entry !== undefined);
    const failed = entries.filter((entry) => entry.status === 'failed');
    const skipped = entries.filter((entry) => entry.status === 'skipped');
    const completed = entries.filter((entry) => entry.status === 'completed');
    const hasFinding = contributors.some((id) => findingScanners.has(id));

    let status: CapabilityStatus;
    let reason: string | null = null;
    if (failed.length > 0) {
      // A failed binary probe is a corrupt install, not a generic error: every
      // failed contributor must be the version check for the capability to be
      // `binary_corrupt`; any other failure stays `error`.
      const corrupt = failed.every((entry) => entry.failureKind === 'version_unverified');
      status = corrupt ? 'binary_corrupt' : 'error';
      reason = describeNonClean(failed);
    } else if (skipped.length === entries.length) {
      // All contributors skipped: surface the most specific finite status.
      const reasons = skipped.map((entry) => entry.skipReason);
      if (reasons.every((value) => value === 'binary_missing')) status = 'binary_missing';
      else if (reasons.every((value) => value === 'version_unsupported')) status = 'version_unsupported';
      else if (reasons.every((value) => value === 'unsupported_target')) status = 'not_applicable';
      else if (reasons.every((value) => value === 'policy_excluded')) status = 'skipped_by_config';
      else status = statusForSkip(reasons[0] ?? null);
      reason = describeNonClean(skipped);
    } else if (skipped.length > 0) {
      // Some contributors ran and some did not: the capability is partial,
      // never clean, even if the completed ones produced findings (the
      // document's summary still reports those findings).
      status = 'partial';
      reason = describeNonClean(skipped);
    } else if (completed.length === entries.length) {
      status = hasFinding ? 'findings' : 'ran_clean';
      reason = null;
    } else {
      status = 'error';
      reason = 'capability has no completed, skipped or failed scanner row';
    }

    capabilities.push({
      id: definition.id,
      status,
      scanners: [...contributors].sort(),
      required: definition.requiredByDefault,
      reason,
    });
  }

  // Requested scanners with no capability mapping are reported, never omitted.
  for (const id of requested) {
    if (mapped.has(id)) continue;
    if (capabilitiesForScanner(id).length > 0) continue;
    const entry = byId.get(id);
    const reason =
      entry?.reason ?? `scanner '${id}' has no capability mapping; it cannot be counted as clean`;
    capabilities.push({
      id,
      status: 'unsupported',
      scanners: [id],
      required: false,
      reason,
    });
  }

  capabilities.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const inScope = capabilities.map((capability) => capability.id);
  const unverified = capabilities
    .filter((capability) => !CLEAN_STATUSES.has(capability.status))
    .map((capability) => capability.id);
  const complete = inScope.length > 0 && unverified.length === 0;

  return { capabilities, inScope, complete, unverified };
}

/** Whether a capability id is a registry capability (not an unmapped scanner row). */
export function isRegistryCapability(id: string): id is CapabilityId {
  return CAPABILITY_DEFINITIONS.some((definition) => definition.id === id);
}
