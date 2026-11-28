/**
 * A spec the operator cannot honour is refused with a reason, at the resource,
 * before anything runs. Silently scanning a default target instead is the same
 * defect as reporting a check that never ran.
 */

import { describe, expect, it } from 'vitest';
import { parseScanSpec } from '../../src/operator/crd.js';

describe('parseScanSpec', () => {
  it('reads the minimal spec and defaults the target type to a repository', () => {
    const parsed = parseScanSpec({ target: '/srv/app' });
    expect(parsed.ok).toBe(true);
    expect(parsed.ok && parsed.spec).toMatchObject({
      target: '/srv/app',
      targetType: 'repository',
      tools: null,
      cron: null,
      schedule: null,
      suspend: false,
    });
  });

  it('parses a schedule', () => {
    const parsed = parseScanSpec({ target: '/srv/app', schedule: '0 3 * * *' });
    expect(parsed.ok).toBe(true);
    expect(parsed.ok && parsed.spec.schedule).toBe('0 3 * * *');
    expect(parsed.ok && parsed.spec.cron?.expression).toBe('0 3 * * *');
  });

  it.each([
    [{}, /spec.target is required/],
    [{ target: '   ' }, /spec.target is required/],
    [{ target: '/srv/app', targetType: 'vm' }, /spec.targetType must be one of/],
    [{ target: '/srv/app', tools: 'opengrep' }, /spec.tools must be a list/],
    [{ target: '/srv/app', tools: ['opengrep', ''] }, /spec.tools must be a list/],
    [{ target: '/srv/app', suspend: 'yes' }, /spec.suspend must be true or false/],
    [{ target: '/srv/app', schedule: 'every night' }, /spec.schedule/],
    [{ target: '/srv/app', schedule: '0 0 30 2 *' }, /has no run in the next 366 days/],
  ])('refuses %j', (spec, message) => {
    const parsed = parseScanSpec(spec);
    expect(parsed.ok).toBe(false);
    expect(parsed.ok === false && parsed.reason).toBe('InvalidSpec');
    expect(parsed.ok === false && parsed.message).toMatch(message);
  });

  it('refuses a missing spec rather than scanning an empty target', () => {
    expect(parseScanSpec(undefined).ok).toBe(false);
    expect(parseScanSpec(null).ok).toBe(false);
    expect(parseScanSpec([]).ok).toBe(false);
  });
});
