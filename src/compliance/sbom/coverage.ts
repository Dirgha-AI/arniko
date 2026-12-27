/**
 * What an SBOM inventory covered, and what it did not.
 *
 * The inventory already carries the facts: `sources` says which files were read
 * or unreadable, `unresolved` names the dependencies the tree does not pin, and
 * a package with no licence carries an empty `licences` list. This module turns
 * them into one record a reader can check without re-deriving the arithmetic,
 * and the emitters write it into the document itself so a consumer that never
 * sees the CLI's stderr still knows what is missing.
 *
 * `complete` is about coverage: every source was read and no dependency is
 * unresolved. A package whose licence the tree does not state is a known gap,
 * counted in `licencesUnknown` and named in `gaps`, never filled with a guess.
 */

import type { SbomCoverage, SbomInventory } from './types.js';

export function inventoryCoverage(
  inventory: Pick<SbomInventory, 'sources' | 'packages' | 'unresolved'>,
): SbomCoverage {
  const sourcesRead = inventory.sources.filter((source) => source.status === 'read').length;
  const sourcesUnreadable = inventory.sources.filter((source) => source.status === 'unreadable').length;
  const licencesUnknown = inventory.packages.filter((pkg) => pkg.licences.length === 0).length;
  const gaps: string[] = [];

  for (const source of inventory.sources) {
    if (source.status === 'unreadable') {
      gaps.push(
        `source ${source.file} (${source.ecosystem}) could not be read${source.detail ? `: ${source.detail}` : ''}; its packages are not in this document`,
      );
    }
  }
  if (inventory.unresolved.length > 0) {
    gaps.push(
      `${inventory.unresolved.length} ${inventory.unresolved.length === 1 ? 'dependency the tree names is' : 'dependencies the tree names are'} unresolved and not in this document`,
    );
  }
  if (licencesUnknown > 0) {
    gaps.push(`${licencesUnknown} of ${inventory.packages.length} packages state no licence; their licence is unknown`);
  }

  return {
    sourcesRead,
    sourcesUnreadable,
    packages: inventory.packages.length,
    unresolved: inventory.unresolved.length,
    licencesUnknown,
    complete: sourcesUnreadable === 0 && inventory.unresolved.length === 0,
    gaps,
  };
}
