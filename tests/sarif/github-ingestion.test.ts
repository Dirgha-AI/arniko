import { describe, expect, it } from 'vitest';
import type { SarifDocument } from '../../src/contract/sarif.js';
import { SARIF_FIXTURES, sarifFixture } from './fixtures.js';

const LEVELS = new Set(['error', 'warning', 'note', 'none']);

function assertRelativeUri(uri: string): void {
  expect(uri.length).toBeGreaterThan(0);
  expect(uri.startsWith('/')).toBe(false);
  expect(uri.startsWith('\\')).toBe(false);
  expect(uri.includes('\\')).toBe(false);
  expect(/^[A-Za-z]:/.test(uri)).toBe(false);
  expect(uri).not.toContain('://');
  expect(uri.split('/')).not.toContain('..');
  expect(uri).not.toContain(' ');
}

function assertIngestible(sarif: SarifDocument): void {
  expect(sarif.version).toBe('2.1.0');
  expect(sarif.runs).toHaveLength(1);
  const run = sarif.runs[0];
  expect(run).toBeDefined();
  const driver = run?.tool.driver;
  expect(driver?.name).toBeTruthy();
  expect(driver?.version).toBeTruthy();
  expect(driver?.informationUri).toMatch(/^https:\/\//);
  expect(driver?.organization).toBe('Dirgha');

  expect(run?.originalUriBaseIds?.['%SRCROOT%']?.uri).toBe('file:///');

  const rules = driver?.rules ?? [];
  const ruleIds = rules.map((rule) => rule.id);
  expect(new Set(ruleIds).size).toBe(ruleIds.length);
  for (const rule of rules) {
    expect(rule.helpUri.length).toBeGreaterThan(0);
    expect(rule.name).toMatch(/^arniko_[a-z0-9_]+$/);
    expect(rule.shortDescription.text.length).toBeGreaterThan(0);
    expect(rule.help?.text.length ?? 0).toBeGreaterThan(0);
    expect(['error', 'warning', 'note', 'none']).toContain(rule.defaultConfiguration?.level);
  }

  for (const result of run?.results ?? []) {
    const index = ruleIds.indexOf(result.ruleId);
    expect(index, `${result.ruleId} has no rule`).toBeGreaterThanOrEqual(0);
    expect(result.ruleIndex).toBe(index);
    expect(LEVELS.has(result.level)).toBe(true);
    expect(result.message.text.length).toBeGreaterThan(0);

    const partial = result.partialFingerprints?.['arniko/finding/v2'];
    expect(typeof partial).toBe('string');
    expect((partial ?? '').length).toBeGreaterThan(0);

    if (result.locations) {
      expect(result.locations.length).toBeGreaterThan(0);
      for (const location of result.locations) {
        const artifact = location.physicalLocation.artifactLocation;
        assertRelativeUri(artifact.uri);
        expect(artifact.uriBaseId).toBe('%SRCROOT%');
        const region = location.physicalLocation.region;
        if (region) {
          expect(Number.isInteger(region.startLine)).toBe(true);
          expect(region.startLine).toBeGreaterThanOrEqual(1);
        }
      }
    }

    for (const suppression of result.suppressions ?? []) {
      expect(['inSource', 'external']).toContain(suppression.kind);
      expect((suppression.justification ?? '').length).toBeGreaterThan(0);
      expect(suppression.properties).toHaveProperty('arniko/suppressionKind');
      expect(suppression.properties).toHaveProperty('arniko/suppressionSource');
      expect(suppression.properties).toHaveProperty('arniko/suppressionExpires');
    }
  }
}

describe('offline GitHub code-scanning ingestion expectations', () => {
  for (const name of SARIF_FIXTURES) {
    it(`meets every ingestion requirement for the ${name} fixture`, () => {
      assertIngestible(sarifFixture(name));
    });
  }

  it('keeps an empty scan valid with an explicit successful invocation', () => {
    const sarif = sarifFixture('empty');
    expect(sarif.runs[0]?.results).toEqual([]);
    expect(sarif.runs[0]?.invocations?.[0]?.executionSuccessful).toBe(true);
    assertIngestible(sarif);
  });

  it('reports all six finding states and no location for an image advisory', () => {
    const allStates = sarifFixture('all-states');
    const states = new Set((allStates.runs[0]?.results ?? []).map((result) => result.properties?.['arniko/state']));
    expect(states).toEqual(new Set(['exploitable', 'reachable', 'present', 'unreachable', 'not_applicable', 'unknown']));

    const image = sarifFixture('image');
    const result = image.runs[0]?.results[0];
    expect(result?.locations).toBeUndefined();
    expect(result?.properties?.['arniko/state']).toBe('present');
  });

  it('normalizes spaces, non-ASCII text, Windows separators and outside-root paths', () => {
    const sarif = sarifFixture('paths');
    const byTitle = new Map(
      (sarif.runs[0]?.results ?? []).map((result) => [result.message.text.split(':')[0], result]),
    );
    const uri = (title: string): string | undefined =>
      byTitle.get(title)?.locations?.[0]?.physicalLocation.artifactLocation.uri;

    expect(uri('Path with spaces')).toBe('src/my%20file.ts');
    expect(uri('Non-ASCII path')).toBe(
      `src/${encodeURIComponent('日本語')}/${encodeURIComponent('файл.ts')}`,
    );
    expect(uri('Windows separators')).toBe('src/windows/dir/file.ts');
    expect(uri('Absolute under root')).toBe('src/absolute.ts');
    expect(uri('Absolute outside root')).toBe('external/secret.ts');
    expect(byTitle.get('Absolute outside root')?.properties?.['arniko/originalPath']).toBe(
      '/outside/place/secret.ts',
    );
    expect(uri('Dot segments')).toBe('src/dot.ts');
    expect(uri('Internal parent segment')).toBe('other.ts');
    expect(uri('Escaping parent segment')).toBe('external/leak.ts');
  });

  it('names missing and failed scanners in invocation notifications', () => {
    const sarif = sarifFixture('missing-scanner');
    const invocation = sarif.runs[0]?.invocations?.[0];
    expect(invocation?.executionSuccessful).toBe(true);
    const texts = (invocation?.toolExecutionNotifications ?? []).map((entry) => entry.message.text);
    expect(texts.some((text) => text.startsWith('betterleaks skipped (binary missing)'))).toBe(true);
    expect(texts.some((text) => text.startsWith('bandit failed (timeout)'))).toBe(true);
    expect(texts.some((text) => text.startsWith('trivy failed (parse error)'))).toBe(true);
  });
});
