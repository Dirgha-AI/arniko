/**
 * `--max-log-list-entries`: the cap on how many entries a log list prints.
 *
 * A list in the log — the rules a run applied, the scanners that were skipped,
 * the rules a pack test did not pass — is a diagnostic, not a result. A long
 * list buries the lines a reader needs, so the CLI prints at most this many
 * entries and says how many it left out. A zero or negative value disables the
 * filter and prints every entry. It never truncates findings, target selection
 * or coverage: those are the report, not the log.
 */

export const DEFAULT_MAX_LOG_LIST_ENTRIES = 100;

export interface LogList {
  shown: string[];
  hidden: number;
}

/** The entries a list prints, and how many were left out. */
export function truncateLogList(entries: readonly string[], max: number): LogList {
  if (max <= 0 || entries.length <= max) return { shown: [...entries], hidden: 0 };
  return { shown: entries.slice(0, max), hidden: entries.length - max };
}

/** One log list as text, with the count of entries left out when it was cut. */
export function formatLogList(entries: readonly string[], max: number, separator = ', '): string {
  const { shown, hidden } = truncateLogList(entries, max);
  const text = shown.join(separator);
  if (hidden === 0) return text;
  return `${text}${separator}… and ${hidden} more (--max-log-list-entries 0 shows all)`;
}

/** Parses the option's value: an integer; zero or negative disables the filter. */
export function parseMaxLogListEntries(raw: string): { value: number } | { error: string } {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return { error: `--max-log-list-entries needs an integer, got '${raw}'` };
  }
  return { value: Number.parseInt(trimmed, 10) };
}
