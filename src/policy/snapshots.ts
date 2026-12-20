/**
 * Snapshot freshness, as a policy sees it.
 *
 * `src/feeds/store.ts` already decides whether a snapshot is readable and how
 * old it is. This module is the policy's reading of that state, and it keeps
 * three things apart that a single boolean would collapse:
 *
 * - **state**: what the feed layer says (current, stale, malformed, absent).
 * - **fresh**: whether the snapshot is inside the window *this policy* asks
 *   for, which may be stricter or looser than the feed layer's default.
 * - **required**: whether the policy refuses to judge without it.
 *
 * A stale snapshot that nobody required is a warning: it was used, and its age
 * is in the exploitability evidence. A stale snapshot a policy required is an
 * error, and the decision exits 2. That is the fail-closed rule: a policy that
 * asks for fresh KEV and gets a month-old file must not report a pass.
 */

import { DEFAULT_STALE_HOURS } from '../feeds/store.js';
import type { FeedCatalog, FeedId, FeedState } from '../feeds/types.js';
import type { PolicyProblem } from './types.js';

/** Every feed a decision reports, always in this order, so the JSON is stable. */
export const FEED_ORDER: readonly FeedId[] = ['kev', 'epss', 'nvd'];

export interface SnapshotReport {
  feed: FeedId;
  /** The feed layer's state. `stale` here is against the default window. */
  state: FeedState;
  /** The snapshot parsed and may be read at all. */
  usable: boolean;
  /** Inside the effective window: the policy's override, or the default. */
  fresh: boolean;
  required: boolean;
  /** `!required || fresh`: the policy's condition on this feed. */
  ok: boolean;
  /** Hours since the snapshot was read, rounded to one decimal. Null when absent. */
  ageHours: number | null;
  staleAfterHours: number;
  readAt: string | null;
  publishedAt: string | null;
  /** One sentence naming why the feed holds this fresh/stale answer. */
  reason: string;
}

export interface SnapshotOutcome {
  reports: SnapshotReport[];
  warnings: string[];
  problems: PolicyProblem[];
}

function ageSentence(report: Pick<SnapshotReport, 'feed' | 'ageHours' | 'staleAfterHours' | 'state'>): string {
  if (report.ageHours === null) return `${report.feed} has no readable snapshot`;
  const beyond = report.ageHours > report.staleAfterHours ? ', past' : ', inside';
  return `${report.feed} snapshot is ${report.ageHours}h old${beyond} the ${report.staleAfterHours}h window (${report.state})`;
}

/**
 * Builds the freshness report for a catalog.
 *
 * A null catalog is a machine that read no feeds at all: every feed is absent
 * with that reason, and a policy that requires one fails with a sentence
 * naming what to run.
 */
export function checkSnapshots(
  catalog: FeedCatalog | null,
  required: readonly FeedId[],
  maxAgeHours: Partial<Record<FeedId, number>>,
  now = new Date()
): SnapshotOutcome {
  const requiredSet = new Set(required);
  const reports: SnapshotReport[] = FEED_ORDER.map((feed) => {
    const status = catalog ? catalog.status[feed] : null;
    const read = status?.read ?? null;
    const state: FeedState = status?.state ?? 'absent';
    const staleAfterHours = maxAgeHours[feed] ?? DEFAULT_STALE_HOURS[feed];
    const ageHours = read ? Math.max(0, (now.getTime() - Date.parse(read.readAt)) / 3_600_000) : null;
    const usable = state === 'current' || state === 'stale';
    const fresh = usable && ageHours !== null && Number.isFinite(ageHours) && ageHours <= staleAfterHours;
    const isRequired = requiredSet.has(feed);
    const reason = status?.reason ?? 'no feed snapshot was read';
    const report: SnapshotReport = {
      feed,
      state,
      usable,
      fresh,
      required: isRequired,
      ok: !isRequired || fresh,
      ageHours: ageHours === null ? null : Math.round(ageHours * 10) / 10,
      staleAfterHours,
      readAt: read?.readAt ?? null,
      publishedAt: read?.publishedAt ?? null,
      reason,
    };
    return report;
  });

  const warnings: string[] = [];
  const problems: PolicyProblem[] = [];
  for (const report of reports) {
    if (report.required && !report.fresh) {
      problems.push({
        code: 'snapshot',
        detail: `the policy requires a fresh ${report.feed} snapshot and ${ageSentence(report)}: ${report.reason}. Run \`arniko feeds refresh\`.`,
      });
    } else if (!report.required && !report.fresh) {
      warnings.push(`${ageSentence(report)}: ${report.reason}`);
    }
  }
  return { reports, warnings, problems };
}
