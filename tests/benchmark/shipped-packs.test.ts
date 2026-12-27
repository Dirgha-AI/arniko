/**
 * The packs Arniko ships to a user, and the fixture every rule in them carries.
 *
 * A rule is the part of this product a reader is asked to trust, so each one
 * carries the corpus's own triple: a `vulnerable/` file it must fire on, a
 * `safe/` twin of the same code with the weakness removed, and a `negative/`
 * that looks wrong and is not. The negative is where a grep pretending to be a
 * rule is caught, because it contains the same call.
 *
 * Two families live here, and they are checked the same way with different
 * engines:
 *
 * - the SAST packs under `rules/first-party/`, run by opengrep;
 * - the credential pack under `rules/secrets/`, run by Arniko's own detector.
 *
 * A rule whose fixture is missing fails this suite. It does not skip: a rule
 * nobody tested is a rule nobody can cite, and silence is how that ships.
 *
 * What the SAST half does not assert: the value a rule captured. Opengrep's
 * report gives the matched range and the tainted metavariables, not the
 * credential a rule meant to extract, so a rule that captured the wrong span
 * would still pass here. The credential half does assert it — `detectText`
 * returns the capture, and every captured value is checked to be text that is
 * really in the fixture, so a rule that synthesised or truncated its capture
 * fails.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { readPackHeaders } from '../../src/scanners/ruleSources.js';
import { loadSecretPack } from '../../src/secrets/pack.js';
import { detectText } from '../../src/secrets/detect.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const FIXTURES = join(REPO, 'benchmark', 'rules', 'fixtures');
const FIRST_PARTY = join(REPO, 'rules', 'first-party');
const SECRETS = join(REPO, 'rules', 'secrets');

const KINDS = ['vulnerable', 'safe', 'negative'] as const;

function hasBinary(name: string): boolean {
  const probe = spawnSync(name, ['--version'], { encoding: 'utf8' });
  return !probe.error && probe.status === 0;
}

const HAS_OPENGREP = hasBinary('opengrep');

interface ShippedRule {
  packStem: string;
  id: string;
  /**
   * The fixture directory's name. A SAST id is `arniko.<class>.<language>`, so
   * the class is the middle segment; the language is not a class and would
   * collide across every rule in the pack.
   */
  suffix: string;
  languages: string[];
}

function readRules(file: string, packStem: string): ShippedRule[] {
  const document = parse(readFileSync(file, 'utf8')) as { rules?: Array<Record<string, unknown>> } | null;
  return (document?.rules ?? []).map((rule) => {
    const id = String(rule['id']);
    const languages = Array.isArray(rule['languages']) ? (rule['languages'] as string[]) : [];
    // A SAST id is `arniko.<class>.<language>`. The class is every segment but
    // the last, whatever the language is: the list of names this used to strip
    // was the list of languages the pack shipped for on the day it was written,
    // and a language added later took the whole id as a directory name.
    const suffix = id.replace(/^arniko\./, '').split('.').slice(0, -1).join('.');
    return { packStem, id, suffix, languages };
  });
}

/** Every SAST pack file under `rules/first-party/`. */
function firstPartyPacks(): Array<{ stem: string; file: string; rules: ShippedRule[] }> {
  return readdirSync(FIRST_PARTY)
    .filter((name) => name.endsWith('.yml') || name.endsWith('.yaml'))
    .sort()
    .map((name) => {
      const stem = `arniko-core-${name.replace(/\.ya?ml$/, '')}`;
      return { stem, file: join(FIRST_PARTY, name), rules: readRules(join(FIRST_PARTY, name), stem) };
    });
}

function filesIn(directory: string): string[] {
  if (!existsSync(directory)) return [];
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    return statSync(path).isDirectory() ? filesIn(path) : statSync(path).size > 0 ? [path] : [];
  });
}

/** Where a finding landed, as `<rule>/<kind>`. */
function classify(path: string, stem: string): { rule: string; kind: string } {
  const parts = path.split(/[\\/]/);
  const at = parts.lastIndexOf(stem);
  return at < 0 ? { rule: '', kind: '' } : { rule: parts[at + 1] ?? '', kind: parts[at + 2] ?? '' };
}

function opengrepFindings(config: string, target: string): Array<{ checkId: string; path: string }> {
  // `--no-git-ignore`, because the scan target is this repository's own fixture
  // tree and part of it is deliberately gitignored: the extracted form of the
  // tarred fixtures (see `benchmark/rules/fixtures/README.md` and
  // `scripts/ensure-captured-fixtures.mjs`) stays out of git so the synthetic
  // provider-shaped tokens stay off the public push. Opengrep's default
  // `--use-git-ignore` respects that entry and silently skips `hardcoded-
  // credentials.aws-key/` entirely, which reads here as "the rule did not fire
  // on its vulnerable file" — a rule that was never read. A conformance scan
  // has to read the tree it is handed, not the tree the VCS admits to.
  const run = spawnSync('opengrep', ['scan', '--config', config, '--json', '--quiet', '--disable-version-check', '--no-git-ignore', target], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (run.status !== 0 && run.status !== 1) throw new Error(`opengrep exited ${run.status}: ${run.stderr}`);
  const parsed = JSON.parse(run.stdout) as { results?: Array<{ check_id: string; path: string }> };
  return (parsed.results ?? []).map((result) => ({ checkId: result.check_id, path: result.path }));
}

describe('the packs a default install ships', () => {
  it('names a pack and a version for every SAST pack file, so a finding can cite it', () => {
    const packs = firstPartyPacks();
    expect(packs.length).toBeGreaterThanOrEqual(3);
    for (const pack of packs) {
      const headers = readPackHeaders(pack.file);
      expect(headers, `${pack.stem} declares no '# pack:' and '# version:' pair`).not.toBeNull();
      expect(headers?.version).toMatch(/^\d+\.\d+\.\d+$/);
      expect(pack.rules.length, `${pack.stem} holds no rules`).toBeGreaterThan(0);
    }
  });

  it('keeps a rule id unique inside its pack, because the fixture directory is its last segment', () => {
    for (const pack of firstPartyPacks()) {
      const seen = new Set<string>();
      for (const rule of pack.rules) {
        expect(seen.has(rule.suffix), `${pack.stem} has two rules called '${rule.suffix}'`).toBe(false);
        seen.add(rule.suffix);
      }
    }
  });

  it('gives every SAST rule a vulnerable fixture, a safe twin and a negative, each holding a file', () => {
    const missing: string[] = [];
    for (const pack of firstPartyPacks()) {
      for (const rule of pack.rules) {
        for (const kind of KINDS) {
          if (filesIn(join(FIXTURES, pack.stem, rule.suffix, kind)).length === 0) {
            missing.push(`${pack.stem}/${rule.suffix}/${kind}`);
          }
        }
      }
    }
    expect(missing).toEqual([]);
  });

  it('gives every credential rule the same three fixtures', () => {
    const pack = loadSecretPack();
    const missing: string[] = [];
    for (const rule of pack.rules) {
      const suffix = rule.id.split('.').pop() ?? rule.id;
      for (const kind of KINDS) {
        if (filesIn(join(FIXTURES, pack.id, suffix, kind)).length === 0) missing.push(`${pack.id}/${suffix}/${kind}`);
      }
    }
    expect(missing).toEqual([]);
  });

  it('leaves no fixture directory without a rule that claims it', () => {
    const claimed = new Set<string>();
    for (const pack of firstPartyPacks()) {
      for (const rule of pack.rules) claimed.add(`${pack.stem}/${rule.suffix}`);
    }
    for (const rule of loadSecretPack().rules) {
      claimed.add(`${loadSecretPack().id}/${rule.id.split('.').pop() ?? rule.id}`);
    }
    // Directories only, at both levels: a captured tree is committed as a
    // `.tar.gz` beside the directory the extractor writes, so
    // `arniko-secrets.tar.gz` and `arniko-core-javascript/hardcoded-credentials
    // .aws-key.tar.gz` are the git-safe storage form of a claimed fixture
    // directory, not fixtures without a rule. Reading a tarball is an ENOTDIR
    // crash at best and a false orphan at worst.
    const subdirectories = (directory: string): string[] =>
      readdirSync(directory).filter((name) => statSync(join(directory, name)).isDirectory());
    const orphans = subdirectories(FIXTURES)
      .filter((stem) => stem.startsWith('arniko-'))
      .flatMap((stem) =>
        subdirectories(join(FIXTURES, stem))
          .filter((directory) => !claimed.has(`${stem}/${directory}`))
          .map((directory) => `${stem}/${directory}`)
      );
    expect(orphans).toEqual([]);
  });
});

describe.skipIf(!HAS_OPENGREP)('every SAST rule against its own fixtures', () => {
  it('fires on the vulnerable file and never on the safe twin or the negative', () => {
    const failures: string[] = [];
    for (const pack of firstPartyPacks()) {
      const target = join(FIXTURES, pack.stem);
      if (!existsSync(target)) {
        // A language file with no fixture tree is a rule set nobody tested, and
        // it is reported rather than skipped.
        failures.push(`${pack.stem}: no fixture tree at benchmark/rules/fixtures/${pack.stem}`);
        continue;
      }
      const results = opengrepFindings(pack.file, target);
      const fired = new Map<string, Set<string>>();
      for (const result of results) {
        const owner = pack.rules.find((rule) => result.checkId === rule.id || result.checkId.endsWith(`.${rule.id}`));
        if (!owner) {
          failures.push(`${pack.stem}: ${result.checkId} fired but the pack does not declare it`);
          continue;
        }
        const where = classify(result.path, pack.stem);
        if (where.kind === '') {
          failures.push(`${pack.stem}/${owner.suffix}: fired outside a fixture directory (${result.path})`);
          continue;
        }
        if (where.rule !== owner.suffix) {
          failures.push(`${pack.stem}/${owner.suffix}: fired inside ${where.rule}/, which is another rule's fixture`);
        }
        const kinds = fired.get(owner.suffix) ?? new Set<string>();
        kinds.add(where.kind);
        fired.set(owner.suffix, kinds);
      }
      for (const rule of pack.rules) {
        const kinds = fired.get(rule.suffix) ?? new Set<string>();
        if (!kinds.has('vulnerable')) failures.push(`${pack.stem}/${rule.suffix}: did not fire on its vulnerable file`);
        if (kinds.has('safe')) failures.push(`${pack.stem}/${rule.suffix}: fired on its safe twin`);
        if (kinds.has('negative')) failures.push(`${pack.stem}/${rule.suffix}: fired on its negative`);
      }
    }
    expect(failures).toEqual([]);
  }, 120_000);
});

describe('every credential rule against its own fixtures', () => {
  it('fires on the vulnerable file and never on the safe twin or the negative', () => {
    const pack = loadSecretPack();
    const failures: string[] = [];
    for (const rule of pack.rules) {
      const suffix = rule.id.split('.').pop() ?? rule.id;
      for (const kind of KINDS) {
        for (const file of filesIn(join(FIXTURES, pack.id, suffix, kind))) {
          const text = readFileSync(file, 'utf8');
          // A scan passes the path relative to the scanned root, as detectTree
          // does; an absolute path here would carry this repository's own
          // `fixtures/` directory into the pack's path allowlists.
          const relativePath = relative(join(FIXTURES, pack.id, suffix, kind), file);
          const hits = detectText(text, relativePath, pack)
            .filter((entry) => entry.suppressed === null)
            .filter((entry) => entry.match.rule.id === rule.id);
          // The captured value has to be text that is really in the file. A rule
          // that synthesised or truncated its capture would pass a check on the
          // rule id alone.
          for (const hit of hits) {
            expect(text.includes(hit.match.secret), `${suffix}: captured a value that is not in ${kind}`).toBe(true);
          }
          const fired = hits.length > 0;
          if (kind === 'vulnerable' && !fired) failures.push(`${suffix}: did not fire on ${kind}`);
          if (kind !== 'vulnerable' && fired) failures.push(`${suffix}: fired on ${kind}`);
        }
      }
    }
    expect(failures).toEqual([]);
  });
});
