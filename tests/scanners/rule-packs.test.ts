/**
 * Every pack the product ships is citable: it declares an id and a version.
 *
 * A detection rate is a claim about a rule set, and a rule set without a
 * version cannot be cited or reproduced. The Python packs got headers when the
 * benchmark needed to pin them; the Java and JavaScript packs did not, so a
 * default install loading them recorded four packs and named two. This test is
 * the gate that keeps a new pack from shipping unversioned, and it is asserted
 * through `describeRulePlan` — the function the scan output and the contract
 * document both read — rather than over the files, so a pack that is named
 * correctly in the documentation and wrongly at runtime fails here.
 */

import { copyFileSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_RULE_SOURCES,
  RULE_SOURCES,
  describeRulePlan,
  firstPartyPackDir,
  packRuleIds,
  planRuleSources,
} from '../../src/scanners/ruleSources.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const RULES = join(REPO, 'rules');

function packFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((entry) => {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) return packFiles(path);
    return path.endsWith('.yml') || path.endsWith('.yaml') ? [path] : [];
  });
}

describe('the packs a default install runs', () => {
  const plan = planRuleSources({}, {});
  const usage = describeRulePlan(plan);

  it('are the ones a scan with no flags applies, and they need no network', () => {
    expect(plan.used.map((entry) => entry.source.id)).toEqual([...DEFAULT_RULE_SOURCES]);
    for (const entry of plan.used) {
      expect(entry.source.bundled).toBe(true);
      expect(entry.source.offline).toBe('available');
    }
  });

  it('are named with the id and version each pack declares', () => {
    const packs = usage.packs.map((pack) => `${pack.id} ${pack.version}`);

    expect(packs).toContain('arniko-core-python 1.5.0');
    expect(packs).toContain('arniko-core-javascript 1.4.0');
    expect(packs).toContain('arniko-core-yaml 1.0.0');
    expect(packs).toContain('arniko-core-html 1.0.0');
    expect(packs).toContain('arniko-python-web 1.2.0');
    expect(usage.packs.every((pack) => pack.version !== null)).toBe(true);
  });

  it('report the rule count the file declares, and a digest of it', () => {
    for (const pack of usage.packs) {
      expect(pack.rules).toBe(packRuleIds(pack.locator).length);
      expect(pack.rules ?? 0).toBeGreaterThan(0);
      expect(pack.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    }
  });

  it('cover every pack the rule-source registry points at', () => {
    // Not every pack in the package: `rules/secrets/arniko-secrets.yml` belongs
    // to an in-process scanner rather than an opengrep rule source, so it is
    // named by a scanner entry and not by this plan. What this holds is the
    // other direction, which is the one that can silently break: a source the
    // registry says a default install runs has to appear in that install.
    const reported = new Set(usage.packs.map((pack) => pack.id));
    for (const source of Object.values(RULE_SOURCES)) {
      if (source.origin !== 'first-party') continue;
      for (const file of packFiles(firstPartyPackDir(source.locator))) {
        const named = readFileSync(file, 'utf8').match(/^#\s*pack:\s*(\S+)\s*$/m)?.[1];
        if (!named) continue;
        const inDefault = DEFAULT_RULE_SOURCES.includes(source.id as (typeof DEFAULT_RULE_SOURCES)[number]);
        if (inDefault) expect(reported.has(named), `${relative(REPO, file)} declares ${named}, which the default plan does not report`).toBe(true);
      }
    }
  });

  it('read a rule directory at any depth, because the engine does', () => {
    // `rules/` holds `first-party/` and `python-web/`, and `OPENGREP_RULES=rules`
    // is a configuration the documentation offers. A reader that looked one
    // level down reported 0 rules for a run that loaded every one of them.
    const usage = describeRulePlan(planRuleSources({ rules: [firstPartyPackDir('rules')] }, {}));

    // Every pack the repository ships, whatever the language: the point of the
    // test is that the reader sees all of them through a directory of
    // directories, so a new pack joining the list is the expected change.
    const reported = usage.packs.map((pack) => `${pack.id} ${pack.version}`);
    for (const expected of [
      'arniko-core-java 2.1.0',
      'arniko-core-python 1.5.0',
      'arniko-core-yaml 1.0.0',
      'arniko-core-html 1.0.0',
      'arniko-python-web 1.2.0',
    ]) {
      expect(reported).toContain(expected);
    }
    expect(reported).toHaveLength(new Set(usage.packs.map((pack) => pack.id)).size);
    expect(usage.packs.every((pack) => (pack.rules ?? 0) > 0)).toBe(true);
  });

  it('count the rules an undeclared locator holds instead of reporting none', () => {
    // An operator's own directory carries no `# pack:` header. It is one
    // unversioned entry carrying the count the files declare. The rules are
    // copied to a temporary directory because a fixture tree holds none, and a
    // test over an empty directory passes whatever the reader does.
    const root = mkdtempSync(join(tmpdir(), 'arniko-undeclared-'));
    writeFileSync(join(root, 'mine.yml'), 'rules:\n  - id: local.one\n    languages: [python]\n  - id: local.two\n    languages: [python]\n');
    const usage = describeRulePlan(planRuleSources({ rules: [root] }, {}));

    expect(usage.packs).toHaveLength(1);
    expect(usage.packs[0]?.version).toBeNull();
    expect(usage.packs[0]?.rules).toBe(2);
  });

  it('record the rules beside a declared pack, not only the declared pack', () => {
    // A directory holding one pack and one hand-written file applied both. An
    // all-or-nothing reader named the pack and hid the file.
    const root = mkdtempSync(join(tmpdir(), 'arniko-mixed-'));
    copyFileSync(firstPartyPackDir('rules/first-party/java.yml'), join(root, 'java.yml'));
    writeFileSync(join(root, 'mine.yml'), 'rules:\n  - id: local.one\n    languages: [python]\n');
    const usage = describeRulePlan(planRuleSources({ rules: [root] }, {}));

    expect(usage.packs.map((pack) => pack.id).sort()).toEqual(['arniko-core-java', 'operator-supplied']);
    expect(usage.packs.find((pack) => pack.id === 'operator-supplied')?.rules).toBe(1);
  });

  it('leave a rule count unknown for a locator with no file to count', () => {
    // `p/secrets` is resolved by the engine over the network. Reporting 0 would
    // say it applied no rules, which is the opposite of what it does.
    const usage = describeRulePlan(planRuleSources({ rules: ['semgrep-secrets'] }, { ARNIKO_ACCEPT_RULE_TERMS: 'semgrep-secrets' }));

    expect(usage.packs).toHaveLength(1);
    expect(usage.packs[0]?.rules).toBeNull();
  });

  it('say which sources were asked for and refused, rather than going quiet', () => {
    const refused = describeRulePlan(planRuleSources({ rules: ['semgrep-secrets'] }, {}));
    expect(refused.packs).toEqual([]);
    expect(refused.excluded.map((entry) => entry.id)).toEqual(['semgrep-secrets']);
    expect(refused.excluded[0]?.reason).toContain(RULE_SOURCES['semgrep-secrets']?.licence.spdx ?? '');
  });
});
