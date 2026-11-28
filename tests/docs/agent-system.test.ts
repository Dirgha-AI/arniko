/**
 * The agent system, asserted rather than trusted.
 *
 * `AGENTS.md`, the per-module contracts, the decision records, the glossary and
 * the test policy are how this repository tells an agent what it must not break.
 * A documentation set that is allowed to drift is worse than none: it reads as
 * authority while describing a repository that no longer exists. So the shape is
 * a test, and a module added without a contract fails here rather than being
 * discovered by the next agent halfway through a change.
 *
 * What this file deliberately does not check: whether the prose is true. That is
 * the reviewer's job (`docs/ownership.md`), and no test can read a claim.
 */

import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '../..');
const at = (...parts: string[]): string => join(ROOT, ...parts);
const read = (...parts: string[]): string => readFileSync(at(...parts), 'utf8');

const DEPARTMENT = /Department ([1-8]) — /;

/** Directories under `src/` that carry code, so each needs a contract. */
function moduleDirectories(): string[] {
  return readdirSync(at('src'))
    .filter((name) => statSync(at('src', name)).isDirectory())
    .filter((name) =>
      readdirSync(at('src', name)).some((file) => file.endsWith('.ts'))
    )
    .sort();
}

/** `tests/...` paths a section names, with trailing punctuation removed. */
function testPaths(section: string): string[] {
  return [...section.matchAll(/tests\/[\w./-]+/g)]
    .map((match) => match[0].replace(/[.,;:)]+$/, '').replace(/\/$/, ''))
    .filter(Boolean);
}

describe('the entry point', () => {
  const root = read('AGENTS.md');

  it('reads in an order that names every part of the system', () => {
    for (const target of [
      'GLOSSARY.md',
      'docs/decisions/README.md',
      'docs/testing.md',
      'docs/ownership.md',
      'src/<module>/AGENTS.md',
    ]) {
      expect(root, `AGENTS.md must name ${target}`).toContain(target);
    }
  });

  it('names the gate command and the same-commit rule', () => {
    expect(root).toContain('pnpm gate');
    expect(root).toMatch(/module documentation, its changelog entry and\s+its tests are in the same commit/);
  });

  it('names the three gates in order', () => {
    expect(root).toMatch(/1\. \*\*Tests that would have caught it\.\*\*/);
    expect(root).toMatch(/2\. \*\*An adversarial audit/);
    expect(root).toMatch(/3\. \*\*Independent review/);
  });
});

describe('module contracts', () => {
  const modules = moduleDirectories();

  it('covers every module directory', () => {
    expect(modules.length).toBeGreaterThan(20);
    for (const module of modules) {
      expect(existsSync(at('src', module, 'AGENTS.md')), `src/${module}/AGENTS.md is missing`).toBe(true);
    }
  });

  it('covers the root files with src/AGENTS.md', () => {
    expect(existsSync(at('src', 'AGENTS.md'))).toBe(true);
  });

  for (const module of modules) {
    describe(`src/${module}`, () => {
      const file = read('src', module, 'AGENTS.md');

      it('has the five sections an agent needs', () => {
        for (const heading of ['## Purpose', '## Invariants', '## Tests', '## Owner', '## Never']) {
          expect(file, `${heading} is missing from src/${module}/AGENTS.md`).toContain(heading);
        }
      });

      it('is short enough to read in two minutes', () => {
        expect(file.split('\n').length).toBeLessThanOrEqual(120);
      });

      it('names a department the organisation defines', () => {
        const owner = file.slice(file.indexOf('## Owner'));
        expect(DEPARTMENT.test(owner), `src/${module}/AGENTS.md names no department`).toBe(true);
        expect(owner).toMatch(/Department [1-8] — /);
      });

      it('appears in the ownership map', () => {
        const map = read('docs', 'ownership.md');
        expect(map, `docs/ownership.md has no row for src/${module}/`).toContain(`\`src/${module}/\``);
      });

      it('names tests that exist, or says there are none', () => {
        const tests = file.slice(file.indexOf('## Tests'), file.indexOf('## Owner'));
        expect(tests.trim().length).toBeGreaterThan(0);
        const paths = testPaths(tests);
        if (paths.length === 0) {
          expect(tests, `src/${module}/AGENTS.md names no test and does not say so`).toMatch(/None|no test/i);
        }
        for (const path of paths) {
          expect(existsSync(at(path)), `src/${module}/AGENTS.md names ${path}, which does not exist`).toBe(true);
        }
      });
    });
  }

  it('maps each module to exactly one owner in the ownership map', () => {
    const rows = read('docs', 'ownership.md')
      .split('\n')
      .filter((line) => line.startsWith('| `src/'));
    for (const module of modules) {
      const matching = rows.filter((row) => row.includes(`\`src/${module}/\``));
      expect(matching.length, `src/${module}/ has ${matching.length} owner rows`).toBe(1);
    }
  });
});

describe('decision records', () => {
  const files = readdirSync(at('docs', 'decisions'))
    .filter((name) => /^\d{4}-.+\.md$/.test(name))
    .sort();
  const index = read('docs', 'decisions', 'README.md');

  it('are numbered without gaps', () => {
    expect(files.length).toBeGreaterThanOrEqual(6);
    files.forEach((file, i) => {
      expect(file.slice(0, 4), `record ${file} is out of order`).toBe(String(i + 1).padStart(4, '0'));
    });
  });

  it('are all indexed', () => {
    for (const file of files) {
      expect(index, `${file} is not in the index`).toContain(`(${file})`);
    }
  });

  it('carry the fields that make them usable', () => {
    for (const file of files) {
      const body = read('docs', 'decisions', file);
      expect(body, `${file} has no status`).toMatch(/^- \*\*Status:\*\* (Proposed|Accepted|Superseded by \d{4})/m);
      expect(body, `${file} has no date`).toMatch(/^- \*\*Date:\*\* \d{4}-\d{2}-\d{2}$/m);
      expect(body, `${file} governs nothing`).toMatch(/^- \*\*Governs:\*\* .+`/m);
      expect(body, `${file} has no decision owner`).toMatch(/^- \*\*Decision owner:\*\* /m);
      for (const heading of ['## Context', '## Decision', '## Consequences']) {
        expect(body, `${file} has no ${heading}`).toContain(heading);
      }
    }
  });

  it('govern paths that exist', () => {
    for (const file of files) {
      const body = read('docs', 'decisions', file);
      const governs = body.match(/^- \*\*Governs:\*\* (.+)$/m)?.[1] ?? '';
      const paths = [...governs.matchAll(/`([^`]+)`/g)].map((m) => m[1]!);
      expect(paths.length, `${file} names no path`).toBeGreaterThan(0);
      for (const path of paths) {
        if (path.includes('*')) continue;
        expect(existsSync(at(path.replace(/\/$/, ''))), `${file} governs ${path}, which does not exist`).toBe(true);
      }
    }
  });
});

describe('the glossary', () => {
  const glossary = read('GLOSSARY.md');

  it('defines the six states', () => {
    for (const state of ['exploitable', 'reachable', 'present', 'unreachable', 'not_applicable', 'unknown']) {
      expect(glossary, `the glossary does not define ${state}`).toContain(`**${state}**`);
    }
  });

  it('defines the words the product depends on', () => {
    for (const term of ['state', 'evidence', 'skip reason', 'false clean', 'narrowing', 'reachability']) {
      expect(glossary.toLowerCase(), `the glossary does not define ${term}`).toContain(`**${term}**`);
    }
  });

  it('refuses the word that asserts an absence nobody measured', () => {
    expect(glossary).toMatch(/\*\*clean\*\* — Not a word this product says/);
  });
});

describe('the test policy', () => {
  const policy = read('docs', 'testing.md');

  it('audits every module', () => {
    for (const module of moduleDirectories()) {
      expect(policy, `docs/testing.md has no audit row for src/${module}/`).toContain(`src/${module}/`);
    }
  });

  it('names the floors that exist', () => {
    const config = read('vitest.config.ts');
    const floors = [...config.matchAll(/'([^']+\/\*\*)': \{ lines: (\d+) \}/g)]
      .map((match) => match[1])
      .filter((glob): glob is string => Boolean(glob));
    expect(floors.length).toBeGreaterThan(0);
    for (const glob of floors) {
      const directory = glob.replace(/\*\*$/, '');
      expect(policy, `docs/testing.md does not record the floor for ${glob}`).toContain(directory);
    }
  });
});

describe('the defect register', () => {
  const register = read('docs', 'defects.md');

  it('has a row per defect with a status and a location', () => {
    const rows = register.split('\n').filter((line) => /^\| D-\d{3} /.test(line));
    expect(rows.length).toBeGreaterThanOrEqual(3);
    for (const row of rows) {
      expect(row, `a defect row has no status: ${row}`).toMatch(/\| (Open|Closed|Accepted risk) \|/);
    }
  });
});

describe('the readme', () => {
  const readme = read('README.md');

  it('asserts no test count that no command produces', () => {
    // A static count on the front page is the same defect as a skipped scanner:
    // it reads as evidence and nobody can reproduce it. The suite prints its own
    // totals, and docs/testing.md records what covers what.
    expect(readme).not.toMatch(/shields\.io\/badge\/tests-/);
    expect(readme).not.toMatch(/\d+ tests? passing/);
  });
});

describe('the changelog', () => {
  it('has an Unreleased section to write into', () => {
    expect(read('CHANGELOG.md')).toContain('## [Unreleased]');
  });
});
