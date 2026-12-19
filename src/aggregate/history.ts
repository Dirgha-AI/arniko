/**
 * The history: an append-only store of runs, and the arithmetic over it.
 *
 * One JSON object per line in `runs.jsonl`, in the order runs were recorded. A
 * line is a whole run, so a crash leaves either the previous file or one more
 * complete run, never a run with half its findings. Nothing is ever rewritten:
 * a correction is another run, and a reader can see both.
 *
 * A line that cannot be read is an issue with its line number, not a silence.
 * Skipping it quietly would make a truncated history look like a short one.
 *
 * The diff is by finding identity, and it refuses to call a disappearance a fix
 * when the newer run ran fewer producers than the older one or reported that it
 * did not complete: absence is only evidence when something looked.
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  anyAccepted,
  runRef,
  summarise,
  type AggregateFinding,
  type AggregateRun,
  type RunDiff,
  type RunSummary,
  type TrendDimension,
  type TrendSeries,
} from './types.js';

/** The one file a store is. */
export const HISTORY_FILE = 'runs.jsonl';

/** A store that cannot answer: a duplicate, a summary that does not add up. */
export class HistoryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HistoryError';
  }
}

export interface HistoryRead {
  runs: AggregateRun[];
  /** Lines that could not be read, and why, with their line numbers. */
  issues: string[];
}

function isRun(value: unknown): value is AggregateRun {
  if (typeof value !== 'object' || value === null) return false;
  const run = value as Partial<AggregateRun>;
  return (
    typeof run.id === 'string' &&
    run.id.length > 0 &&
    typeof run.createdAt === 'string' &&
    !Number.isNaN(Date.parse(run.createdAt)) &&
    Array.isArray(run.findings) &&
    typeof run.summary === 'object' &&
    run.summary !== null
  );
}

/** The key a trend groups a finding by. */
function trendKey(finding: AggregateFinding, by: TrendDimension): string {
  if (by === 'rule') return finding.ruleId;
  return finding.package ?? '(no package)';
}

/**
 * The difference between two runs, by finding identity.
 *
 * `comparable` is the honesty bit: it is false when a producer that ran in the
 * older run is absent from the newer one or the newer run reported itself
 * incomplete. The lists are still computed, and the reason says why a removal
 * is not yet a fix.
 */
export function diffRuns(from: AggregateRun, to: AggregateRun): RunDiff {
  const missing = from.producers.filter(
    (producer) => !to.producers.some((entry) => entry.name === producer.name),
  );
  const reasons: string[] = [];
  if (missing.length > 0) {
    reasons.push(
      `${missing.map((producer) => producer.name).join(', ')} ran in ${from.id} and not in ${to.id}, so a finding that is absent may not have been re-checked`,
    );
  }
  if (!to.complete) {
    reasons.push(`${to.id} reported that its execution did not complete`);
  }
  const comparable = reasons.length === 0;
  const reason = comparable ? null : reasons.join('; ');

  const before = new Map(from.findings.map((finding) => [finding.id, finding]));
  const after = new Map(to.findings.map((finding) => [finding.id, finding]));

  const added: AggregateFinding[] = [];
  const unchanged: AggregateFinding[] = [];
  const newlySuppressed: AggregateFinding[] = [];
  const noLongerSuppressed: AggregateFinding[] = [];
  for (const [id, finding] of after) {
    const previous = before.get(id);
    if (!previous) {
      added.push(finding);
      continue;
    }
    unchanged.push(finding);
    if (!previous.suppressed && finding.suppressed) newlySuppressed.push(finding);
    if (previous.suppressed && !finding.suppressed) noLongerSuppressed.push(finding);
  }
  const removed = from.findings.filter((finding) => !after.has(finding.id));

  return {
    from: runRef(from),
    to: runRef(to),
    comparable,
    reason,
    added,
    removed,
    unchanged,
    newlySuppressed,
    noLongerSuppressed,
    counts: {
      added: added.length,
      removed: removed.length,
      unchanged: unchanged.length,
      newlySuppressed: newlySuppressed.length,
      noLongerSuppressed: noLongerSuppressed.length,
    },
  };
}

/**
 * Per-key counts over every run, in recording order.
 *
 * A key that appeared in one run and not the next gets an explicit zero point,
 * so a gap is a measured zero rather than a missing x value. Suppressed findings
 * are counted apart, never subtracted from the total.
 */
export function trendOf(runs: readonly AggregateRun[], by: TrendDimension): TrendSeries[] {
  const keys = new Set<string>();
  for (const run of runs) for (const finding of run.findings) keys.add(trendKey(finding, by));

  return [...keys]
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))
    .map((key) => ({
      key,
      points: runs.map((run) => {
        const group = run.findings.filter((finding) => trendKey(finding, by) === key);
        const suppressed = group.filter((finding) => finding.suppressed).length;
        return {
          runId: run.id,
          createdAt: run.createdAt,
          total: group.length,
          suppressed,
          actionable: group.length - suppressed,
        };
      }),
    }));
}

/**
 * A directory holding one append-only history file.
 *
 * The class is the only writer, and `append` refuses a run whose summary does
 * not match its findings: a stored summary is what every list and API answer
 * prints, and a wrong one would be a number with no derivation.
 */
export class RunStore {
  readonly directory: string;

  constructor(directory: string) {
    this.directory = resolve(directory);
  }

  /** The history file this store reads and appends. */
  get file(): string {
    return join(this.directory, HISTORY_FILE);
  }

  /** Appends one run. Throws `HistoryError` on a duplicate or an inconsistent run. */
  append(run: AggregateRun): void {
    if (!isRun(run)) throw new HistoryError('a run needs an id, a parseable createdAt, findings and a summary');
    const ids = new Set<string>();
    for (const finding of run.findings) {
      if (ids.has(finding.id)) throw new HistoryError(`run ${run.id} reports finding ${finding.id} twice`);
      ids.add(finding.id);
      // A suppressed flag with no record behind it is the silent drop this whole
      // module forbids, and a record with no flag hides the finding from the
      // actionable set while the count says otherwise.
      const accepted = anyAccepted(finding.suppressions);
      if (finding.suppressed !== accepted) {
        throw new HistoryError(
          `run ${run.id} finding ${finding.id} is marked suppressed=${finding.suppressed} but its ${finding.suppressions.length} suppression record(s) ${accepted ? 'exclude' : 'exclude nothing'}`,
        );
      }
    }
    const recomputed = summarise(run.findings);
    if (JSON.stringify(recomputed) !== JSON.stringify(run.summary)) {
      throw new HistoryError(
        `run ${run.id}'s summary does not match its findings: it says ${run.summary.total} total and ${run.summary.suppressed} suppressed, the findings are ${recomputed.total} and ${recomputed.suppressed}`,
      );
    }
    const existing = this.read();
    if (existing.runs.some((entry) => entry.id === run.id)) {
      throw new HistoryError(`run ${run.id} is already in the history at ${this.file}`);
    }
    mkdirSync(this.directory, { recursive: true });
    appendFileSync(this.file, `${JSON.stringify(run)}\n`, 'utf8');
  }

  /** Every readable run, in recording order, and every line that was not readable. */
  read(): HistoryRead {
    if (!existsSync(this.file)) return { runs: [], issues: [] };
    const runs: AggregateRun[] = [];
    const issues: string[] = [];
    const seen = new Set<string>();
    const lines = readFileSync(this.file, 'utf8').split('\n');
    for (const [index, line] of lines.entries()) {
      if (line.trim() === '') continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch (error) {
        issues.push(`line ${index + 1} is not JSON (${(error as Error).message}), so it was not read`);
        continue;
      }
      if (!isRun(parsed)) {
        issues.push(`line ${index + 1} is not a run with an id, a createdAt, findings and a summary`);
        continue;
      }
      if (seen.has(parsed.id)) {
        issues.push(`line ${index + 1} repeats run ${parsed.id}; the first entry is the one kept`);
        continue;
      }
      const findingIds = new Set<string>();
      const duplicate = parsed.findings.find((finding) => {
        if (findingIds.has(finding.id)) return true;
        findingIds.add(finding.id);
        return false;
      });
      if (duplicate) {
        issues.push(
          `line ${index + 1} run ${parsed.id} reports finding ${duplicate.id} twice, so the line was not read`,
        );
        continue;
      }
      if (JSON.stringify(summarise(parsed.findings)) !== JSON.stringify(parsed.summary)) {
        issues.push(
          `line ${index + 1} run ${parsed.id}'s summary does not match its findings; the line is kept as written`,
        );
      }
      seen.add(parsed.id);
      runs.push(parsed);
    }
    return { runs, issues };
  }

  /** Every readable run, oldest first. */
  runs(): AggregateRun[] {
    return this.read().runs;
  }

  /** One run by id, or null. */
  get(id: string): AggregateRun | null {
    return this.read().runs.find((run) => run.id === id) ?? null;
  }

  /** The newest runs, newest last, up to `count`. */
  latest(count = 2): AggregateRun[] {
    return this.read().runs.slice(-count);
  }

  /** The difference between two stored runs. Unknown ids are a `HistoryError`. */
  diff(fromId: string, toId: string): RunDiff {
    const from = this.get(fromId);
    if (!from) throw new HistoryError(`no run ${fromId} in ${this.file}`);
    const to = this.get(toId);
    if (!to) throw new HistoryError(`no run ${toId} in ${this.file}`);
    return diffRuns(from, to);
  }

  /** Per-key series over every stored run. */
  trend(by: TrendDimension): TrendSeries[] {
    return trendOf(this.read().runs, by);
  }
}

/** The summary of a run that a caller built elsewhere, checked against its findings. */
export function summaryOf(findings: readonly AggregateFinding[]): RunSummary {
  return summarise(findings);
}
