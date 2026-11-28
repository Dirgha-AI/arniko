/**
 * The schedule decides whether a scan happens at all. A next-run that is wrong
 * by an hour, or a schedule that never fires and says nothing, is the quietest
 * failure this operator can have.
 */

import { describe, expect, it } from 'vitest';
import { nextRun, parseCron } from '../../src/operator/schedule.js';

function cron(expression: string) {
  const parsed = parseCron(expression);
  if (!parsed.ok) throw new Error(`expected '${expression}' to parse: ${parsed.message}`);
  return parsed.cron;
}

const next = (expression: string, after: string) => {
  const at = nextRun(cron(expression), new Date(after));
  return at === null ? null : at.toISOString();
};

describe('parseCron', () => {
  it.each([
    ['0 * * * *'],
    ['*/5 * * * *'],
    ['0 0 1 1 *'],
    ['15,45 9-17 * * mon-fri'],
    ['0 0 * * 7'],
  ])('accepts %s', (expression) => {
    expect(parseCron(expression).ok).toBe(true);
  });

  it.each([
    ['* * * *', 'five fields'],
    ['60 * * * *', 'outside 0-59'],
    ['* 24 * * *', 'outside 0-23'],
    ['0 0 0 * *', 'outside 1-31'],
    ['0 0 * 13 *', 'outside 1-12'],
    ['0 0 * * 8', 'outside 0-7'],
    ['*/0 * * * *', 'step must be at least 1'],
    ['5-1 * * * *', 'runs backwards'],
    ['nonsense * * * *', 'is not a number'],
  ])('refuses %s', (expression) => {
    expect(parseCron(expression).ok).toBe(false);
  });

  it('refuses a schedule with no run in the horizon instead of accepting and never firing', () => {
    // 30 February exists in no year. A parser that accepts this leaves an
    // operator that reports nothing, forever.
    const parsed = parseCron('0 0 30 2 *');
    expect(parsed.ok).toBe(false);
    expect(parsed.ok === false && parsed.message).toMatch(/has no run in the next 366 days/);
  });
});

describe('nextRun', () => {
  it('finds the next minute', () => {
    expect(next('* * * * *', '2026-11-24T10:00:00.000Z')).toBe('2026-11-24T10:01:00.000Z');
  });

  it('is strictly after the given instant, never the instant itself', () => {
    expect(next('0 * * * *', '2026-11-24T10:00:00.000Z')).toBe('2026-11-24T11:00:00.000Z');
  });

  it('finds the next hour', () => {
    expect(next('0 * * * *', '2026-11-24T10:30:00.000Z')).toBe('2026-11-24T11:00:00.000Z');
  });

  it('crosses midnight', () => {
    expect(next('0 0 * * *', '2026-11-24T23:59:00.000Z')).toBe('2026-11-25T00:00:00.000Z');
  });

  it('walks the hour list in order', () => {
    expect(next('15,45 9-17 * * *', '2026-11-24T09:20:00.000Z')).toBe('2026-11-24T09:45:00.000Z');
  });

  it('honours a day-of-week range, Monday to Friday', () => {
    // 2026-11-27 is a Friday; the next weekday run is Monday the 30th.
    expect(next('0 9 * * mon-fri', '2026-11-27T10:00:00.000Z')).toBe('2026-11-30T09:00:00.000Z');
  });

  it('treats day-of-month and day-of-week as either-matches when both are restricted', () => {
    // The 1st of the month, or any Monday. From Tuesday 24 Nov 2026 the next
    // match is Monday 30 Nov, which is earlier than 1 Dec.
    expect(next('0 0 1 * mon', '2026-11-24T10:00:00.000Z')).toBe('2026-11-30T00:00:00.000Z');
  });

  it('counts Sunday as 0 and as 7', () => {
    expect(next('0 0 * * 7', '2026-11-24T10:00:00.000Z')).toBe('2026-11-29T00:00:00.000Z');
    expect(next('0 0 * * 0', '2026-11-24T10:00:00.000Z')).toBe('2026-11-29T00:00:00.000Z');
  });

  it('skips a month with no matching day', () => {
    // February has no 31st. From 1 February the next 31st is March's.
    expect(next('0 0 31 * *', '2026-02-01T00:00:00.000Z')).toBe('2026-03-31T00:00:00.000Z');
  });

  it('finds the 31st of a month that has one, from the 30th', () => {
    expect(next('0 0 31 * *', '2026-03-30T12:00:00.000Z')).toBe('2026-03-31T00:00:00.000Z');
  });

  it('crosses a year boundary', () => {
    expect(next('0 0 1 1 *', '2026-11-24T10:00:00.000Z')).toBe('2027-01-01T00:00:00.000Z');
  });

  it('refuses a schedule whose next run is past the horizon, and says the horizon', () => {
    // 29 February does come round, in 2028, which is 462 days out. The message
    // states that limit rather than claiming the schedule never fires.
    const parsed = parseCron('0 0 29 2 *');
    expect(parsed.ok).toBe(false);
    expect(parsed.ok === false && parsed.message).toMatch(/next 366 days/);
  });
});
