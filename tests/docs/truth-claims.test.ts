/**
 * The front-page claims, checked against the code that makes them true.
 *
 * The roadmap and README are what a reader sees before any command runs. A
 * private-working-copy line, a stale release count or a language list that
 * stopped at the last release is the same defect as a badge with no command
 * behind it: it reads as evidence and nobody can reproduce it. This file holds
 * the claims that can be compared with the tree to the tree.
 */

import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { LANG_EXTENSIONS } from '../../src/graph/languages.js';
import { LANGUAGE_IDENTITIES } from '../../src/graph/language-identity.js';

const ROOT = resolve(__dirname, '../..');
const read = (...parts: string[]): string => readFileSync(join(ROOT, ...parts), 'utf8');

const pkg = JSON.parse(read('package.json')) as {
  version: string;
  description: string;
  engines: { node: string };
};
const matrix = JSON.parse(read('benchmark', 'rule-matrix.json')) as {
  scanners: { 'arniko-iac': { totalChecks: number } };
};

describe('the roadmap describes this repository, not an older copy of it', () => {
  const roadmap = read('ROADMAP.md');

  it('does not call the repository a private working copy', () => {
    expect(roadmap).not.toMatch(/private working copy/i);
  });

  it('does not quote a stale verification date or test count', () => {
    expect(roadmap).not.toMatch(/Verified on 23 Nov 2026/);
    expect(roadmap).not.toMatch(/\b57 tests pass\b/);
  });

  it('names the current release line from package.json', () => {
    expect(roadmap).toContain(pkg.version);
  });

  it('names the 1.0.0 release bar it is working toward', () => {
    expect(roadmap).toContain('1.0.0');
    expect(roadmap).toMatch(/B1[–-]B10|B1-B10/);
  });
});

describe('the README claims match the code', () => {
  const readme = read('README.md');

  it('states the language count the graph bindings implement', () => {
    const bindings = Object.keys(LANG_EXTENSIONS).length;
    expect(readme).toContain(`Reachability covers ${bindings} languages`);
    expect(readme).toContain(`A call graph over ${bindings} languages`);
  });

  it('names every language identity the graph binds', () => {
    for (const identity of LANGUAGE_IDENTITIES) {
      if (identity.lang === null || identity.id === 'jsx') continue;
      const tokens = [identity.id, ...identity.aliases].map((token) => token.toLowerCase());
      const named = tokens.some((token) =>
        new RegExp(`(?:^|[^A-Za-z0-9_])${token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:[^A-Za-z0-9_]|$)`, 'i').test(
          readme,
        ),
      );
      expect(named, `README does not name ${identity.id}`).toBe(true);
    }
    expect(readme).toMatch(/JSX partial/);
  });

  it('states the Node floor package.json declares', () => {
    expect(pkg.engines.node).toBe('>=22.13.0');
    expect(readme).toContain('22.13');
  });

  it('links only to files that exist', () => {
    const links = [...readme.matchAll(/\]\(([^)]+)\)/g)]
      .map((match) => match[1] ?? '')
      .filter((target) => target && !/^(https?:|mailto:|#)/.test(target));
    expect(links.length).toBeGreaterThan(0);
    for (const link of links) {
      const target = link.split('#')[0] ?? '';
      expect(existsSync(resolve(ROOT, dirname('README.md'), target)), `README links to missing ${link}`).toBe(true);
    }
  });
});

describe('the package description states the shipped IaC check count', () => {
  it('matches the generated rule matrix', () => {
    const total = matrix.scanners['arniko-iac'].totalChecks;
    expect(pkg.description).toContain(`${total} native IaC checks`);
  });
});
