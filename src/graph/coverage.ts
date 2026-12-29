/**
 * The file half of coverage.
 *
 * A scan reports which scanners ran; it used to say nothing about which source
 * files the code analysis read, so a C file in `firmware/` produced neither a
 * finding nor a line admitting it had not been looked at. This module produces
 * that line's data: every source file the walk saw, either indexed or grouped
 * under the reason it was not.
 *
 * It costs a directory walk, not an index: the walk runs whether or not the
 * graph built one, so a scan with the graph off still says "nothing was
 * analysed" rather than implying everything was.
 */

import { resolve } from 'node:path';
import type { AnalysisCoverage } from '../contract/types.js';
import { notRunCensus, walkRepository } from './indexer.js';
import type { GraphDescription } from './provider.js';

/**
 * What was analysed, and what was not.
 *
 * A ready analysis answers from the census its own walk produced, so the counts
 * are the ones the graph actually indexed. Anything else — no graph configured,
 * a refusal, or an analysis nothing asked a question of — walks the tree and
 * reports the files as `analysis_not_run`, because "the tool was not asked" and
 * "the tool found nothing" are different sentences.
 */
export function analysisCoverage(
  target: string,
  description: GraphDescription | null,
  selectedFiles?: readonly string[] | null
): AnalysisCoverage {
  if (description?.status === 'ready' && !selectedFiles) {
    return { ...description.census, graph: { status: 'ready', reason: null } };
  }
  try {
    const walk = walkRepository(target);
    if (selectedFiles) {
      // The target selection is the authority on what this scan reads, so the
      // census counts only the files it selected: a file the operator excluded
      // is not a source this run failed to analyse.
      const selected = new Set(selectedFiles.map((file) => resolve(file)));
      walk.modelled = walk.modelled.filter((file) => selected.has(resolve(file.abs)));
      walk.unanalysed = walk.unanalysed.filter((file) => selected.has(resolve(target, file.path)));
      walk.excludedDirs = [];
    }
    const census = notRunCensus(walk);
    if (description?.status === 'ready') {
      // A ready graph indexed the modelled files; only the rest is not analysed.
      const indexed = walk.modelled.length;
      const notAnalysed = census.notAnalysed.filter((group) => group.reason !== 'analysis_not_run');
      return {
        seen: indexed + notAnalysed.reduce((total, group) => total + group.count, 0),
        indexed,
        notAnalysed,
        graph: { status: 'ready', reason: null },
      };
    }
    return {
      ...census,
      graph: description?.status === 'unavailable'
        ? { status: 'failed', reason: description.reason }
        : { status: description?.status === 'idle' ? 'idle' : 'off', reason: null },
    };
  } catch {
    // An unreadable target is a scan-level failure the caller already reports;
    // an empty census here must not pretend the tree was covered.
    return {
      seen: 0,
      indexed: 0,
      notAnalysed: [],
      graph: { status: 'failed', reason: 'the scan target could not be read' },
    };
  }
}
