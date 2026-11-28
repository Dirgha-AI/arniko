/**
 * SARIF for a pull-request check.
 *
 * The head document is projected exactly as `arniko scan --format sarif` projects
 * it, with one addition: each result carries what the comparison found about it,
 * so a code-scanning alert shows whether the finding is new on this branch or was
 * already there.
 *
 * Two rules hold here and are tested:
 *
 * - The state is a property (`arniko/state`), never a SARIF level and never a
 *   suppression. `unreachable` and `unknown` stay visible alerts, because a
 *   reviewer needs to see a finding the analysis could not resolve.
 * - A suppression appears only where a policy rule excluded the finding, which
 *   is the only case where `not_applicable` exists.
 *
 * Findings that left with the base commit are not projected: they are not in the
 * head scan, and code scanning closes an alert when its result stops appearing.
 *
 * The projection is never narrowed by `--only-introduced`. The comment is a view
 * for a reviewer and can leave out what did not change; an alert that stops
 * appearing is closed, and closing a pre-existing finding because a report was
 * filtered would be the false clean this command exists to prevent.
 */

import { sarifFromContract, type SarifDocument } from '../contract/sarif.js';
import type { ContractFinding } from '../contract/types.js';
import type { CiResult } from './types.js';

export interface CiSarifOptions {
  driverName?: string;
  toolVersion?: string;
}

export function ciSarif(result: CiResult, options: CiSarifOptions = {}): SarifDocument {
  const changes = new Map<string, { change: string; previousState: string | null; appearance: string | null }>();
  for (const change of result.diff.changes) {
    if (!change.head) continue;
    changes.set(change.head.id, {
      change: change.kind,
      previousState: change.base?.state ?? null,
      appearance: change.appearance?.disposition ?? null,
    });
  }

  return sarifFromContract(result.head.document, {
    driverName: options.driverName ?? 'arniko',
    toolVersion: options.toolVersion,
    suppressions: 'policy-exclusions',
    extraProperties: (finding: ContractFinding) => {
      const entry = changes.get(finding.id);
      if (!entry) return null;
      return {
        'arniko/change': entry.change,
        ...(entry.previousState ? { 'arniko/previousState': entry.previousState } : {}),
        // Only a new finding carries one: whether the base run showed it arrived
        // with the change, or never read the file it is in.
        ...(entry.appearance ? { 'arniko/introduced': entry.appearance } : {}),
      };
    },
  });
}
