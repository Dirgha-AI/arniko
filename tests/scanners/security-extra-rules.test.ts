/**
 * The opt-in extra pack: every rule against the three fixtures it has to tell
 * apart, with the real engine when it is installed.
 *
 * The pack is bundled and offline but not in the default set, so the published
 * suite digests stay pinned. Its own fixtures are the evidence that each rule
 * fires on the weakness and stays quiet on the safe twin and the negative.
 */

import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const PACK = join(REPO, 'rules', 'security-extra', 'security-extra.yml');
const FIXTURES = join(REPO, 'rules', 'security-extra', 'fixtures');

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

function rules(): Rule[] {
  const document = parse(readFileSync(PACK, 'utf8')) as { rules?: Rule[] };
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

describe('the arniko-extra pack describes itself', () => {
  it('carries the header a suite can cite and namespaced, unique rules', () => {
    const text = readFileSync(PACK, 'utf8');
    expect(/^# pack: (\S+)$/m.exec(text)?.[1]).toBe('arniko-extra');
    expect(/^# version: (\d+\.\d+\.\d+)$/m.exec(text)?.[1]).toBe('1.0.0');
    const all = rules();
    expect(all.length).toBeGreaterThanOrEqual(3);
    const ids = all.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const rule of all) expect(rule.id).toMatch(/^arniko\.[a-z0-9-]+\.[a-z]+$/);
  });

  it('carries the mapping, class and limitation a consumer needs', () => {
    for (const rule of rules()) {
      expect(rule.message?.trim().length, rule.id).toBeGreaterThan(40);
      expect(['ERROR', 'WARNING', 'INFO'], rule.id).toContain(rule.severity);
      expect(rule.metadata['cwe'], rule.id).toBeTruthy();
      expect(rule.metadata['owasp'], rule.id).toBeTruthy();
      expect(rule.metadata['category'], rule.id).toBe('security');
      expect(rule.metadata['arniko.class'], rule.id).toBeTruthy();
      expect(String(rule.metadata['arniko.limitation'] ?? '').trim().length, rule.id).toBeGreaterThan(40);
    }
  });

  it('gives every class the three fixtures and leaves no orphan directory', () => {
    const declared = new Set(rules().map((rule) => suffix(rule.id)));
    for (const name of declared) {
      for (const kind of ['vulnerable', 'safe', 'negative']) {
        expect(filesIn(join(FIXTURES, name, kind)).length, `${name} has no ${kind} fixture`).toBeGreaterThan(0);
      }
    }
    for (const name of readdirSync(FIXTURES)) {
      expect(declared.has(name), `${name} has fixtures but no rule`).toBe(true);
    }
  });
});

describe.skipIf(!hasBinary('opengrep'))('the arniko-extra pack against its fixtures', () => {
  interface Run {
    results: Array<{ check_id: string; path: string }>;
  }

  function scan(): Run {
    const tree = mkdtempSync(join(tmpdir(), 'arniko-extra-pack-'));
    cpSync(FIXTURES, tree, { recursive: true });
    const stdout = execFileSync('opengrep', ['scan', '--config', PACK, '--json', '--no-git-ignore', '--quiet', tree], {
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    });
    const parsed = JSON.parse(stdout) as Run;
    expect(Array.isArray(parsed.results)).toBe(true);
    return parsed;
  }

  it('fires on every vulnerable fixture and on nothing else', () => {
    const run = scan();
    const fired = new Map<string, Set<string>>();
    for (const result of run.results) {
      const parts = result.path.split('/');
      const kind = parts[parts.length - 2] ?? '';
      const rule = parts[parts.length - 3] ?? '';
      if (rule === '' || kind === '') continue;
      const bucket = fired.get(`${kind}/${rule}`) ?? new Set<string>();
      bucket.add(result.check_id);
      fired.set(`${kind}/${rule}`, bucket);
    }

    for (const rule of rules()) {
      const name = suffix(rule.id);
      const hits = [...(fired.get(`vulnerable/${name}`) ?? new Set())];
      const own = hits.filter((id) => id === rule.id || id.endsWith(`.${rule.id}`));
      expect(own.length, `${rule.id} did not fire on its vulnerable fixture`).toBeGreaterThan(0);
    }
    for (const fixture of readdirSync(FIXTURES)) {
      for (const kind of ['safe', 'negative']) {
        const hits = [...(fired.get(`${kind}/${fixture}`) ?? new Set())];
        expect(hits, `${fixture}/${kind} produced ${hits.join(', ')}`).toEqual([]);
      }
    }
  }, 60_000);
});
