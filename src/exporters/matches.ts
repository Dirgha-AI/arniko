/**
 * Matches-only output: the target names that contain at least one finding.
 *
 * One path per line, sorted and deduplicated, relative to the scan root. It is
 * not a count and not a list of candidate targets: a file with no finding is
 * absent, and a finding with no file location cannot name a target. The run's
 * coverage and gate sentences stay on stderr, so a redirect captures only the
 * names.
 */

import type { ContractDocument } from '../contract/types.js';

export function filesWithMatches(document: ContractDocument): string {
  const files = new Set<string>();
  for (const finding of document.findings) {
    const file = finding.location?.file;
    if (!file) continue;
    const relative = file.replace(/^\.\//, '').replace(/^\/+/, '');
    if (relative.length > 0) files.add(relative);
  }
  return [...files].sort().join('\n');
}
