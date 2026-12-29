/**
 * Matches-only output: the target names that contain at least one finding, one
 * path per line, sorted and deduplicated. Not a count and not a candidate-target
 * list; coverage and the gate sentence stay on stderr.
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
