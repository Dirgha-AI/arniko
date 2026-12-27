/**
 * The opt-in agentic pack: every rule against the three fixtures it has to
 * tell apart, with the real engine when it is installed.
 *
 * The pack is bundled and offline but not in the default set, so the published
 * suite digests stay pinned. Its own fixtures are the evidence that each rule
 * fires on the weakness and stays quiet on the safe twin and the negative.
 */

import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { testPacks } from '../../src/rules/verdict.js';
import { AGENTIC_CLASSES, AGENTIC_LOCATOR, DEFAULT_RULE_SOURCES, RULE_SOURCES } from '../../src/scanners/ruleSources.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const PACK_PY = join(REPO, 'rules', 'agentic', 'agentic-python.yml');
const PACK_JS = join(REPO, 'rules', 'agentic', 'agentic-javascript.yml');
const FIXTURES_PY = join(REPO, 'rules', 'agentic', 'fixtures-python');
const FIXTURES_JS = join(REPO, 'rules', 'agentic', 'fixtures-javascript');

const hasBinary = (name: string): boolean => {
  try {
    execFileSync('which', [name], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
};

interface Rule {
  id: string;
  languages: string[];
  severity: string;
  message: string;
  metadata: Record<string, unknown>;
}

function rulesOf(file: string): Rule[] {
  const document = parse(readFileSync(file, 'utf8')) as { rules?: Rule[] };
  return document.rules ?? [];
}

function suffix(id: string): string {
  return id.split('.')[1] ?? id;
}

function filesIn(directory: string): string[] {
  try {
    return readdirSync(directory).filter((name) => statSync(join(directory, name)).isFile());
  } catch {
    return [];
  }
}

describe('the arniko-agentic packs describe themselves', () => {
  it('carry the header a suite can cite and namespaced, unique rules', () => {
    for (const [file, id, fixtures] of [
      [PACK_PY, 'arniko-agentic-python', 'fixtures-python'],
      [PACK_JS, 'arniko-agentic-javascript', 'fixtures-javascript'],
    ] as const) {
      const text = readFileSync(file, 'utf8');
      expect(/^# pack: (\S+)$/m.exec(text)?.[1]).toBe(id);
      expect(/^# version: (\d+\.\d+\.\d+)$/m.exec(text)?.[1]).toBe('1.0.0');
      expect(/^# fixture-name: (\S+)$/m.exec(text)?.[1]).toBe('class');
      expect(/^# fixtures: (\S+)$/m.exec(text)?.[1]).toBe(fixtures);
      const all = rulesOf(file);
      expect(all.length).toBe(7);
      const ids = all.map((rule) => rule.id);
      expect(new Set(ids).size).toBe(ids.length);
      for (const rule of all) expect(rule.id).toMatch(/^arniko\.[a-z0-9-]+\.[a-z]+$/);
    }
  });

  it('cover the seven classes the registry claims', () => {
    const declared = new Set([...rulesOf(PACK_PY), ...rulesOf(PACK_JS)].map((rule) => suffix(rule.id)));
    expect([...declared].sort()).toEqual([...AGENTIC_CLASSES].sort());
    const source = RULE_SOURCES['arniko-agentic'];
    expect(source?.locator).toBe(AGENTIC_LOCATOR);
    expect(source?.origin).toBe('first-party');
    expect(source?.bundled).toBe(true);
    expect(source?.offline).toBe('available');
    expect([...(source?.covers ?? [])]).toEqual([...AGENTIC_CLASSES]);
    expect(DEFAULT_RULE_SOURCES).not.toContain('arniko-agentic');
  });

  it('carries the mapping, class and limitation a consumer needs', () => {
    for (const rule of [...rulesOf(PACK_PY), ...rulesOf(PACK_JS)]) {
      expect(rule.message?.trim().length, rule.id).toBeGreaterThan(40);
      expect(['ERROR', 'WARNING', 'INFO'], rule.id).toContain(rule.severity);
      expect(rule.metadata['cwe'], rule.id).toBeTruthy();
      expect(rule.metadata['owasp'], rule.id).toBeTruthy();
      expect(rule.metadata['category'], rule.id).toBe('security');
      expect(rule.metadata['arniko.class'], rule.id).toBe(suffix(rule.id));
      expect(String(rule.metadata['arniko.limitation'] ?? '').trim().length, rule.id).toBeGreaterThan(40);
    }
  });

  it('gives every class the three fixtures and leaves no orphan directory', () => {
    for (const [file, fixtures] of [
      [PACK_PY, FIXTURES_PY],
      [PACK_JS, FIXTURES_JS],
    ] as const) {
      const declared = new Set(rulesOf(file).map((rule) => suffix(rule.id)));
      for (const name of declared) {
        for (const kind of ['vulnerable', 'safe', 'negative']) {
          expect(filesIn(join(fixtures, name, kind)).length, `${name} has no ${kind} fixture`).toBeGreaterThan(0);
        }
      }
      for (const name of readdirSync(fixtures)) {
        expect(declared.has(name), `${name} has fixtures but no rule`).toBe(true);
      }
    }
  });
});

describe.skipIf(!hasBinary('opengrep'))('the arniko-agentic packs against their fixtures', () => {
  it('passes every rule through the rules harness with the real engine', async () => {
    const report = await testPacks({
      root: REPO,
      binary: 'opengrep',
      timeoutMs: 120_000,
      packs: [PACK_PY, PACK_JS],
    });
    expect(report.problems).toEqual([]);
    expect(report.status).toBe('passed');
    expect(report.totals.rules).toBe(14);
    expect(report.totals.passed).toBe(14);
    expect(report.totals.percent).toBe(100);
    for (const pack of report.packs) {
      expect(pack.problems, pack.id).toEqual([]);
      expect(pack.coverage.percent, pack.id).toBe(100);
      expect(pack.rules.every((rule) => rule.state === 'pass'), pack.id).toBe(true);
    }
  }, 180_000);
});
