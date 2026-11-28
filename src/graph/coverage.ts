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
export function analysisCoverage(target: string, description: GraphDescription | null): AnalysisCoverage {
  if (description?.status === 'ready') return { ...description.census, graph: { status: 'ready', reason: null } };
  try {
    return {
      ...notRunCensus(walkRepository(target)),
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
