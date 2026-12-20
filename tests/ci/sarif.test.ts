/**
 * SARIF for a pull-request check.
 *
 * GitHub's code scanning reads a result's `suppressions` as "hide this alert".
 * That is right for a finding a policy rule excluded, and wrong for everything
 * else: an `unreachable` result is an analysis that finished, and an `unknown`
 * result is an analysis that could not decide. Neither is a decision to ignore
 * the finding, and writing either as a suppression is how a scan that stopped
 * looking comes to look like a fix.
 *
 * So the state travels in `arniko/state` and only a policy exclusion suppresses.
 * These tests hold both halves, plus the shape code scanning needs to accept the
 * file at all.
 */

import { describe, expect, it } from 'vitest';
import { ciSarif } from '../../src/ci/sarif.js';
import { sarifFromContract } from '../../src/contract/sarif.js';
import { COMPLETED, SECRETS_SKIPPED, SQLI, ciResultFor, documentFor } from './fixtures.js';

const LEVELS = new Set(['error', 'warning', 'note', 'none']);

describe('SARIF for a pull request', () => {
  it('produces a document code scanning accepts', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED },
    });
    const sarif = ciSarif(result, { toolVersion: '0.2.0' });
    const run = sarif.runs[0];

    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toContain('sarif-schema-2.1.0.json');
    expect(run?.tool.driver.name).toBe('arniko');
    expect(run?.tool.driver.version).toBe('0.2.0');
    expect(run?.invocations?.[0]?.executionSuccessful).toBe(true);

    const ruleIds = new Set((run?.tool.driver.rules ?? []).map((rule) => rule.id));
    for (const entry of run?.results ?? []) {
      expect(ruleIds.has(entry.ruleId)).toBe(true);
      expect(LEVELS.has(entry.level)).toBe(true);
      expect(entry.message.text.length).toBeGreaterThan(0);
      const region = entry.locations?.[0]?.physicalLocation.region;
      expect(region?.startLine).toBeGreaterThanOrEqual(1);
      expect(entry.locations?.[0]?.physicalLocation.artifactLocation.uri).toBe('src/db.ts');
      expect(entry.locations?.[0]?.physicalLocation.artifactLocation.uriBaseId).toBe('%SRCROOT%');
      expect(entry.partialFingerprints?.['arniko/finding/v2']).toBeTruthy();
      expect(entry.ruleIndex).toBe(
        (run?.tool.driver.rules ?? []).findIndex((rule) => rule.id === entry.ruleId),
      );
      expect(run?.tool.driver.rules.find((rule) => rule.id === entry.ruleId)?.helpUri.length ?? 0).toBeGreaterThan(0);
    }
    expect(run?.originalUriBaseIds?.['%SRCROOT%']?.uri).toBe('file:///');
  });

  it('carries the state as a property and what changed about it', async () => {
    const result = await ciResultFor({
      base: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'unreachable' }], scanners: COMPLETED },
    });
    const entry = ciSarif(result).runs[0]?.results[0];

    expect(entry?.properties?.['arniko/state']).toBe('unreachable');
    expect(entry?.properties?.['arniko/change']).toBe('state_changed');
    expect(entry?.properties?.['arniko/previousState']).toBe('exploitable');
  });

  it('does not suppress an unreachable finding', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'unreachable' }], scanners: COMPLETED },
    });
    const entry = ciSarif(result).runs[0]?.results[0];
    expect(entry?.suppressions).toBeUndefined();
    expect(entry?.properties?.['arniko/state']).toBe('unreachable');
  });

  it('does not suppress a finding the analysis could not decide', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'unknown' }], scanners: COMPLETED },
    });
    const entry = ciSarif(result).runs[0]?.results[0];
    expect(entry?.suppressions).toBeUndefined();
    expect(entry?.properties?.['arniko/state']).toBe('unknown');
  });

  it('suppresses only what a policy rule excluded, and names the rule', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'not_applicable' }], scanners: COMPLETED },
    });
    const entry = ciSarif(result).runs[0]?.results[0];
    expect(entry?.suppressions?.[0]?.justification).toContain('policy:fixtures-excluded');
    expect(entry?.properties?.['arniko/state']).toBe('not_applicable');
  });

  it('can be told to write no suppressions at all', async () => {
    const document = await documentFor({
      findings: [{ ...SQLI, state: 'not_applicable' }],
      scanners: COMPLETED,
    });
    const entry = sarifFromContract(document, { suppressions: 'none' }).runs[0]?.results[0];
    expect(entry?.suppressions).toBeUndefined();
    expect(entry?.properties?.['arniko/state']).toBe('not_applicable');
  });

  it('tells code scanning which scanner did not run, so its alerts are not read as fixed', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'reachable' }], scanners: SECRETS_SKIPPED },
    });
    const notifications = ciSarif(result).runs[0]?.invocations?.[0]?.toolExecutionNotifications ?? [];
    const secret = notifications.find((entry) => entry.message.text.startsWith('betterleaks skipped'));
    expect(secret?.level).toBe('warning');
    expect(secret?.message.text).toContain('betterleaks: not found on PATH');
  });

  it('marks a scan that did not complete as unsuccessful', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED, status: 'failed', error: 'the index was corrupt' },
    });
    const invocation = ciSarif(result).runs[0]?.invocations?.[0];
    expect(invocation?.executionSuccessful).toBe(false);
    expect(invocation?.toolExecutionNotifications?.[0]).toMatchObject({ level: 'error' });
  });
});
