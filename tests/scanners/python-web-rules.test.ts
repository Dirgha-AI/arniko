/**
 * The web class packs, Java and Python: every rule, against the three files it
 * has to tell apart.
 *
 * A rule in this pack is a claim that a defect an engineer would file is
 * present, so the test is the same one the corpus packs answer: a `vulnerable`
 * file where the rule fires, a `safe` twin of the same code with the weakness
 * removed where it does not, and a `negative` that looks wrong and is not — the
 * refusal that mentions `md5`, the request value used only in a comparison, the
 * cookie whose `Secure` flag comes from configuration.
 *
 * Two assertions the corpus pack's test does not make, because these packs are
 * measured on an outside suite and a rule that fires on everything would score
 * well on a corpus whose labels it does not round-trip:
 *
 * - every rule in every pack is run over every fixture here, so a new rule that
 *   fires on a neighbour's `safe` file fails rather than quietly widening;
 * - a `negative` file must produce *no* finding from any rule in the pack, not
 *   merely none from its own.
 *
 * Runs where opengrep is installed. Absent binary is a skip with a name, never a
 * pass.
 */

import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const REPO = fileURLToPath(new URL('../..', import.meta.url));

/**
 * The packs this harness covers, and where each keeps its fixtures.
 *
 * Three, because a rule that is a language class rather than a web class lives
 * in the shared pack — path traversal moved there when it turned out to be
 * declared in both packs under one id — and a rule whose fixtures stayed behind
 * the old boundary would be a rule nobody runs against them. The Java web pack
 * is the same kind of pack as the Python one: five classes OWASP Benchmark Java
 * does not measure, so the fixtures here are the only evidence a rule fires on
 * the defect and not on its neighbours.
 */
const PACKS = [
  {
    name: 'arniko-python-web',
    version: '1.1.0',
    language: 'python',
    file: join(REPO, 'rules', 'python-web', 'python-web.yml'),
    fixtures: join(REPO, 'rules', 'python-web', 'fixtures'),
    minimum: 10,
    everyRule: true,
  },
  {
    name: 'arniko-java-web',
    version: '1.0.0',
    language: 'java',
    file: join(REPO, 'rules', 'java-web', 'java-web.yml'),
    fixtures: join(REPO, 'rules', 'java-web', 'fixtures'),
    minimum: 15,
    everyRule: true,
  },
  {
    name: 'arniko-core-python',
    version: '1.2.0',
    language: 'python',
    file: join(REPO, 'rules', 'first-party', 'python.yml'),
    fixtures: join(REPO, 'rules', 'first-party', 'fixtures'),
    minimum: 6,
    /**
     * Whether every rule must bring fixtures. The web pack's rules were written
     * with them and are held to it; the shared pack's older rules are not, and
     * this harness asserts only that a fixture directory which exists belongs to
     * a rule — path traversal's moved here, so it is covered rather than orphaned.
     */
    everyRule: false,
  },
] as const;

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

function rules(pack: (typeof PACKS)[number]): Rule[] {
  const document = parse(readFileSync(pack.file, 'utf8')) as { rules?: Rule[] };
  return document.rules ?? [];
}

/**
 * The class a rule covers, which is how its fixture directory is named.
 *
 * `arniko.<class>.<language>`, the namespace the rest of the pack uses; the
 * class is the segment after `arniko.`, not the last one.
 */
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

for (const pack of PACKS) {
  describe(`the ${pack.name} pack describes itself`, () => {
    it('carries the header a suite can cite', () => {
      const text = readFileSync(pack.file, 'utf8');
      expect(/^# pack: (\S+)$/m.exec(text)?.[1]).toBe(pack.name);
      expect(/^# version: (\d+\.\d+\.\d+)$/m.exec(text)?.[1]).toBe(pack.version);
    });

    it('holds rules, each namespaced, unique and for one language', () => {
      const all = rules(pack);
      expect(all.length).toBeGreaterThanOrEqual(pack.minimum);
      const ids = all.map((rule) => rule.id);
      expect(new Set(ids).size).toBe(ids.length);
      for (const rule of all) {
        expect(rule.id).toMatch(new RegExp(`^arniko\\.[a-z0-9-]+\\.${pack.language}$`));
        expect(rule.languages).toEqual([pack.language]);
      }
    });

    it('carries the mapping, the class and the limitation a consumer needs', () => {
      for (const rule of rules(pack)) {
        expect(rule.message?.trim().length, rule.id).toBeGreaterThan(40);
        expect(['ERROR', 'WARNING', 'INFO'], rule.id).toContain(rule.severity);
        expect(rule.metadata['cwe'], rule.id).toBeTruthy();
        expect(rule.metadata['owasp'], rule.id).toBeTruthy();
        expect(rule.metadata['category'], rule.id).toBe('security');
        expect(rule.metadata['arniko.class'], rule.id).toBeTruthy();
        expect(String(rule.metadata['arniko.limitation'] ?? '').trim().length, rule.id).toBeGreaterThan(40);
      }
    });

    it('gives every rule the three fixtures it has to tell apart', () => {
      if (pack.everyRule) {
        for (const rule of rules(pack)) {
          const directory = join(pack.fixtures, suffix(rule.id));
          for (const kind of ['vulnerable', 'safe', 'negative']) {
            expect(filesIn(join(directory, kind)).length, `${rule.id} has no ${kind} fixture`).toBeGreaterThan(0);
          }
        }
      }
      // And no fixture directory belongs to a rule that is not in the pack.
      const declared = new Set(rules(pack).map((rule) => suffix(rule.id)));
      for (const name of readdirSync(pack.fixtures)) {
        expect(declared.has(name), `${name} has fixtures but no rule`).toBe(true);
      }
    });
  });

  describe.skipIf(!hasBinary('opengrep'))(`the ${pack.name} pack against its own fixtures, with the real engine`, () => {
    interface Run {
      results: Array<{ check_id: string; path: string }>;
    }

    function scan(): Run {
      // Copied out of the checkout: opengrep skips `tests/` by default and a run
      // that read nothing would pass every assertion below.
      const tree = mkdtempSync(join(tmpdir(), 'arniko-pack-'));
      cpSync(pack.fixtures, tree, { recursive: true });
      const stdout = execFileSync('opengrep', ['scan', '--config', pack.file, '--json', '--no-git-ignore', '--quiet', tree], {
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

      // The rule under test, not merely something in its directory: a neighbour
      // firing on a file whose own rule had gone silent would satisfy a count and
      // say nothing about the rule it named.
      for (const rule of rules(pack)) {
        const name = suffix(rule.id);
        if (!pack.everyRule && filesIn(join(pack.fixtures, name, 'vulnerable')).length === 0) continue;
        const hits = [...(fired.get(`vulnerable/${name}`) ?? new Set())];
        const own = hits.filter((id) => id === rule.id || id.endsWith(`.${rule.id}`));
        expect(own.length, `${rule.id} did not fire on its vulnerable fixture (saw: ${hits.join(', ') || 'nothing'})`).toBeGreaterThan(0);
      }

      // Not "its own safe twin", which a rule with an over-broad sink passes while
      // it fires on the neighbour's. Every rule runs over every fixture here, so
      // the assertion is on the file, not on the pair: no `safe` file and no
      // `negative` file may produce a finding from any rule in the pack. The XSS
      // rule's `return $BODY` sink was caught by exactly this and by nothing else.
      for (const fixture of readdirSync(pack.fixtures)) {
        for (const kind of ['safe', 'negative']) {
          const hits = [...(fired.get(`${kind}/${fixture}`) ?? new Set())];
          expect(hits, `${fixture}/${kind} produced findings: ${hits.join(', ')}`).toEqual([]);
        }
      }

      // Nothing outside the pack's own rules is configured, so any other check id
      // is a rule the pack did not declare and the count above would hide.
      const declared = new Set(rules(pack).map((rule) => rule.id));
      for (const result of run.results) {
        const matched = [...declared].some((id) => result.check_id === id || result.check_id.endsWith(`.${id}`));
        expect(matched, `${result.check_id} is not in the pack`).toBe(true);
      }
    }, 120_000);
  });
}
