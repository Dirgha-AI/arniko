/**
 * Five-field cron, in UTC, for the operator's schedule.
 *
 * Two decisions, both about not lying to the person who wrote the schedule:
 *
 * 1. A schedule that never fires is rejected at parse time, not discovered by
 *    waiting. `0 0 31 2 *` is a valid-looking expression with no run in it, and
 *    a scheduler that quietly never runs it is indistinguishable from one that
 *    is broken.
 * 2. The next run is found by walking forward one minute at a time. It is a few
 *    hundred thousand set lookups in the worst case and costs nothing at a
 *    reconcile interval, and it is correct for the day-of-month and
 *    day-of-week rule below, which arithmetic shortcuts get wrong.
 *
 * The day rule is Vixie cron's: when both day-of-month and day-of-week are
 * restricted, a day matching either one runs. When only one is restricted, only
 * that one counts.
 */

/** How far ahead a schedule may point before it is called unfireable. */
const HORIZON_DAYS = 366;

export interface Cron {
  expression: string;
  minutes: Set<number>;
  hours: Set<number>;
  daysOfMonth: Set<number>;
  months: Set<number>;
  daysOfWeek: Set<number>;
  /** Both restricted means either may match, as Vixie cron does. */
  dayOfMonthRestricted: boolean;
  dayOfWeekRestricted: boolean;
}

export type CronParse = { ok: true; cron: Cron } | { ok: false; message: string };

const RANGES: Array<[name: string, min: number, max: number]> = [
  ['minute', 0, 59],
  ['hour', 0, 23],
  ['day of month', 1, 31],
  ['month', 1, 12],
  ['day of week', 0, 7],
];

const NAMES: Array<Record<string, number>> = [
  {},
  {},
  {},
  { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 },
  { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 },
];

function parseField(field: string, index: number): { ok: true; values: Set<number>; restricted: boolean } | { ok: false; message: string } {
  const [name, min, max] = RANGES[index]!;
  const values = new Set<number>();
  if (field === '*') {
    // Expanded, not left empty. The walk iterates these sets, so an empty field
    // meaning "every value" is a schedule that matches nothing.
    for (let value = min; value <= max; value += 1) values.add(value);
    return { ok: true, values, restricted: false };
  }

  for (const part of field.split(',')) {
    if (part === '') return { ok: false, message: `${name} field has an empty item` };

    const [rangeText, stepText] = part.split('/');
    if (stepText !== undefined && !/^\d+$/.test(stepText)) {
      return { ok: false, message: `${name} step '${stepText}' is not a number` };
    }
    const step = stepText === undefined ? 1 : Number(stepText);
    if (step < 1) return { ok: false, message: `${name} step must be at least 1` };

    let from: number;
    let to: number;
    if (rangeText === '*') {
      from = min;
      to = max;
    } else if (rangeText!.includes('-')) {
      const [startText, endText] = rangeText!.split('-');
      from = valueOf(startText!, index);
      to = valueOf(endText!, index);
      if (Number.isNaN(from) || Number.isNaN(to)) {
        return { ok: false, message: `${name} range '${rangeText}' is not a pair of numbers` };
      }
      if (from > to) return { ok: false, message: `${name} range '${rangeText}' runs backwards` };
    } else {
      from = valueOf(rangeText!, index);
      to = stepText === undefined ? from : max;
      if (Number.isNaN(from)) return { ok: false, message: `${name} value '${rangeText}' is not a number` };
    }

    if (from < min || to > max) {
      return { ok: false, message: `${name} value is outside ${min}-${max}: '${part}'` };
    }
    for (let value = from; value <= to; value += step) values.add(value);
  }

  return { ok: true, values, restricted: true };
}

function valueOf(text: string, index: number): number {
  const named = NAMES[index]![text.toLowerCase()];
  if (named !== undefined) return named;
  return /^\d+$/.test(text) ? Number(text) : Number.NaN;
}

export function parseCron(expression: string): CronParse {
  const fields = expression.trim().split(/\s+/);
  if (fields.length !== 5) {
    return { ok: false, message: `a schedule has five fields (minute hour day-of-month month day-of-week), got ${fields.length}` };
  }

  const parsed: Array<Set<number>> = [];
  const restricted: boolean[] = [];
  for (let index = 0; index < 5; index += 1) {
    const field = parseField(fields[index]!, index);
    if (!field.ok) return { ok: false, message: field.message };
    parsed.push(field.values);
    restricted.push(field.restricted);
  }

  // Sunday is 0 and 7. Fold 7 into 0 once, so the walk compares one value.
  const daysOfWeek = new Set<number>();
  for (const day of parsed[4]!) daysOfWeek.add(day === 7 ? 0 : day);

  const cron: Cron = {
    expression: expression.trim(),
    minutes: parsed[0]!,
    hours: parsed[1]!,
    daysOfMonth: parsed[2]!,
    months: parsed[3]!,
    daysOfWeek,
    dayOfMonthRestricted: restricted[2]!,
    dayOfWeekRestricted: restricted[4]!,
  };

  if (nextRun(cron, new Date()) === null) {
    // Rejected here, where the author is still looking, rather than after a
    // week of nothing happening.
    return { ok: false, message: `'${expression}' has no run in the next ${HORIZON_DAYS} days` };
  }
  return { ok: true, cron };
}

function matches(cron: Cron, when: Date): boolean {
  if (!cron.minutes.has(when.getUTCMinutes())) return false;
  if (!cron.hours.has(when.getUTCHours())) return false;
  if (!cron.months.has(when.getUTCMonth() + 1)) return false;

  const dayOfMonth = cron.daysOfMonth.has(when.getUTCDate());
  const dayOfWeek = cron.daysOfWeek.has(when.getUTCDay());
  if (cron.dayOfMonthRestricted && cron.dayOfWeekRestricted) return dayOfMonth || dayOfWeek;
  if (cron.dayOfMonthRestricted) return dayOfMonth;
  if (cron.dayOfWeekRestricted) return dayOfWeek;
  return true;
}

/**
 * The first matching instant strictly after `after`, or null when the schedule
 * has no run in the horizon.
 */
export function nextRun(cron: Cron, after: Date): Date | null {
  const start = new Date(Math.floor(after.getTime() / 60_000) * 60_000 + 60_000);
  const limit = start.getTime() + HORIZON_DAYS * 24 * 60 * 60_000;

  // Step a day at a time when the hour set does not admit the current hour.
  // Every candidate is still checked minute by minute inside a matching hour,
  // so the answer is the same as a full walk and the common case is fast.
  const candidate = new Date(start);
  while (candidate.getTime() <= limit) {
    if (!cron.months.has(candidate.getUTCMonth() + 1)) {
      candidate.setUTCMonth(candidate.getUTCMonth() + 1, 1);
      candidate.setUTCHours(0, 0, 0, 0);
      continue;
    }
    if (!matchesDay(cron, candidate)) {
      candidate.setUTCDate(candidate.getUTCDate() + 1);
      candidate.setUTCHours(0, 0, 0, 0);
      continue;
    }
    for (const hour of [...cron.hours].sort((a, b) => a - b)) {
      for (const minute of [...cron.minutes].sort((a, b) => a - b)) {
        const exact = new Date(candidate);
        exact.setUTCHours(hour, minute, 0, 0);
        if (exact.getTime() >= start.getTime() && matches(cron, exact)) return exact;
      }
    }
    candidate.setUTCDate(candidate.getUTCDate() + 1);
    candidate.setUTCHours(0, 0, 0, 0);
  }
  return null;
}

function matchesDay(cron: Cron, when: Date): boolean {
  const dayOfMonth = cron.daysOfMonth.has(when.getUTCDate());
  const dayOfWeek = cron.daysOfWeek.has(when.getUTCDay());
  if (cron.dayOfMonthRestricted && cron.dayOfWeekRestricted) return dayOfMonth || dayOfWeek;
  if (cron.dayOfMonthRestricted) return dayOfMonth;
  if (cron.dayOfWeekRestricted) return dayOfWeek;
  return true;
}
