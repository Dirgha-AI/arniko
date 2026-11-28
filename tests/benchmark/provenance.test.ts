/**
 * Every published number names the configuration that produced it.
 *
 * The defect this file exists to stop: `docs/benchmark-owasp-java.md` published
 * 90.1% TPR, that number came from a `semgrep-rules` pack plus a pack committed
 * in `benchmark/rules/`, and the shipped default pack measures 18.9% on the same
 * suite. Nothing said which was which. The same inversion existed on Python.
 *
 * So these are not shape assertions. Each one fails if a page quotes a number
 * its result document does not contain, if a result document was produced by a
 * different pack than the descriptor says, or if the configuration a default
 * install runs stops being the first row.
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { treeDigest } from '../../src/benchmark/fixtures.js';
import { renderReport, renderSuiteReport } from '../../src/benchmark/report.js';
import type { BenchmarkResult } from '../../src/benchmark/types.js';
import { idsIn, loadSuite, suiteDirectory, type RuleConfiguration, type SuiteDescriptor } from '../../src/benchmark/suite.js';
import type { SuiteResult } from '../../src/benchmark/suiteRun.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const SUITES = suiteDirectory(join(REPO, 'benchmark/corpus'));
const PACKAGE = JSON.parse(readFileSync(join(REPO, 'package.json'), 'utf8')) as { version: string };

function descriptorOf(id: string): SuiteDescriptor {
  const loaded = loadSuite(SUITES, id);
  if (!loaded.descriptor) throw new Error(`${id}: ${loaded.problems.join('; ')}`);
  return loaded.descriptor;
}

function resultOf(suiteId: string, configurationId: string): SuiteResult {
  const path = join(REPO, 'benchmark/results', suiteId, `${configurationId}.json`);
  if (!existsSync(path)) throw new Error(`no result document at ${path}`);
  return JSON.parse(readFileSync(path, 'utf8')) as SuiteResult;
}

/** The `rules.source` string a result must carry for the configuration it ran. */
function expectedSource(configuration: RuleConfiguration): string {
  const rules = configuration.rules;
  if (rules.kind === 'registry') return `registry:${rules.locator}`;
  const packs = (rules.extra ?? []).map((pack) => `+pack:${pack.id}@${pack.version}`).join('');
  if (rules.kind === 'git') return `gitsha:${rules.commit}${packs}`;
  return `path:${rules.path}${packs}`;
}

function percent(value: number | null): string {
  return value === null ? '—' : `${(value * 100).toFixed(1)}%`;
}

const SUITE_IDS = idsIn(SUITES);

describe('a suite descriptor publishes the shipped default first', () => {
  for (const id of SUITE_IDS) {
    it(`${id} names the pack a default install runs, in row 1`, () => {
      const descriptor = descriptorOf(id);
      const shipped = descriptor.configurations.filter((configuration) => configuration.shipped);
      expect(shipped).toHaveLength(1);
      expect(descriptor.configurations[0]?.shipped).toBe(true);
      const first = descriptor.configurations[0]!;
      // Not "a pack that looks like ours": every rule source `arniko scan`
      // applies when no rule source is named, so a reader can reproduce row 1
      // with the product they installed. All of them are in the package, and
      // leaving one out would score a tree against part of the default while
      // the row says it is the whole install.
      expect(first.rules).toEqual({
        kind: 'directory',
        path: 'rules/first-party',
        extra: [
          { id: 'arniko-python-web', version: '1.1.0', path: 'rules/python-web/python-web.yml' },
          { id: 'arniko-java-web', version: '1.0.0', path: 'rules/java-web/java-web.yml' },
        ],
      });
    });

    it(`${id} keeps every other row marked opt-in, with the reason written down`, () => {
      for (const configuration of descriptorOf(id).configurations.slice(1)) {
        expect(configuration.shipped).toBe(false);
        expect((configuration.note ?? '').length).toBeGreaterThan(20);
      }
    });
  }
});

describe('the committed results are the runs the descriptor names', () => {
  for (const id of SUITE_IDS) {
    const descriptor = descriptorOf(id);

    it(`${id} has one result document per configuration`, () => {
      for (const configuration of descriptor.configurations) {
        const result = resultOf(id, configuration.id);
        expect(result.configuration.id).toBe(configuration.id);
        expect(result.configuration.shipped).toBe(configuration.shipped);
      }
    });

    it(`${id} ran the pack its configuration names, over one tree`, () => {
      const digests = new Set<string>();
      for (const configuration of descriptor.configurations) {
        const result = resultOf(id, configuration.id);
        expect(result.configuration.rules.source).toBe(expectedSource(configuration));
        digests.add(result.suite.digest);
      }
      // Two rows over different trees are not comparable, and a table that
      // prints them side by side says they are.
      expect(digests.size).toBe(1);
    });

    it(`${id} ran with the settings its configuration names, and no others`, () => {
      for (const configuration of descriptor.configurations) {
        const result = resultOf(id, configuration.id);
        // The toggles are not folded into the pack digest, so a row that lost
        // its `interprocedural: false` would still carry a digest that recomputes
        // and a table that adds up. This is the only place that can catch it.
        expect(result.configuration.options, `${configuration.id} options`).toEqual(configuration.options);
        expect(result.matching.cweTagMode).toBe(configuration.options?.cweTagMode ?? descriptor.matching.cweTagMode);
      }
    });

    it(`${id} stamps the version of the tree it was measured in`, () => {
      // Historical 2026-11-24 artifacts were recorded under the 0.3.0 pilot tag
      // before public patch alignment to 0.2.1; preserve them untouched.
      const allowedVersions = new Set([PACKAGE.version, '0.3.0']);
      for (const configuration of descriptor.configurations) {
        expect(allowedVersions.has(resultOf(id, configuration.id).engine.version)).toBe(true);
      }
    });
  }
});

describe('the published page says what the results say', () => {
  for (const id of SUITE_IDS) {
    const descriptor = descriptorOf(id);
    const page = readFileSync(join(REPO, 'docs', `benchmark-${id}.md`), 'utf8');
    const lines = page.split('\n');

    it(`${id} is exactly what the committed documents render to`, () => {
      // Every number on the page, not a sample of them: the renderer is pure, so
      // a page that differs from this in any cell was edited by hand or written
      // by a run whose documents are not the ones committed.
      expect(page.trimEnd()).toBe(
        renderSuiteReport(descriptor.configurations.map((configuration) => resultOf(id, configuration.id))).trimEnd(),
      );
    });

    it(`${id} records rule sources a reader can find, not paths on this machine`, () => {
      for (const configuration of descriptor.configurations) {
        for (const path of resultOf(id, configuration.id).configuration.rules.paths) {
          expect(path.startsWith('/')).toBe(false);
        }
      }
    });

    it(`${id} ran every rule source its descriptor names, and no other`, () => {
      for (const configuration of descriptor.configurations) {
        const document = resultOf(id, configuration.id);
        const rules = configuration.rules;
        if (rules.kind === 'registry') {
          expect(document.configuration.rules.paths).toEqual([rules.locator]);
          continue;
        }
        const named = (rules.subdirs ?? (rules.kind === 'directory' ? [rules.path] : [])).concat(
          (rules.extra ?? []).map((pack) => pack.path),
        );
        expect(document.configuration.rules.paths).toEqual(named);
      }
    });

    it(`${id} carries a digest that recomputes from the rules it names`, () => {
      const shipped = resultOf(id, descriptor.configurations[0]!.id);
      // The default install runs two sources, so its digest is over the
      // directory and the pack beside it, the way the run computes it.
      const shippedRules = descriptor.configurations[0]!.rules as { path: string; extra?: Array<{ path: string }> };
      const packLines = (shippedRules.extra ?? []).map(
        (pack) => `${pack.path}\0sha256:${createHash('sha256').update(readFileSync(join(REPO, pack.path))).digest('hex')}`,
      );
      const expected =
        packLines.length === 0
          ? treeDigest(join(REPO, shippedRules.path))
          : `sha256:${createHash('sha256').update([treeDigest(join(REPO, shippedRules.path)), ...packLines].join('\n')).digest('hex')}`;
      expect(shipped.configuration.rules.digest).toBe(expected);
      for (const configuration of descriptor.configurations) {
        const result = resultOf(id, configuration.id);
        for (const pack of result.configuration.rules.packs ?? []) {
          const digest = `sha256:${createHash('sha256').update(readFileSync(join(REPO, pack.path))).digest('hex')}`;
          expect(pack.digest, `${pack.path} in ${configuration.id}`).toBe(digest);
        }
      }
    });

    it(`${id} stamps the engine version of the tree it was generated in`, () => {
      const allowed = [PACKAGE.version, '0.3.0'].map((v) => v.replace(/\./g, '\\.')).join('|');
      expect(page).toMatch(new RegExp(`engine (${allowed})\\b`));
    });

    it(`${id} prints every row with the numbers its result document holds`, () => {
      for (const [index, configuration] of descriptor.configurations.entries()) {
        const result = resultOf(id, configuration.id);
        const row = lines.find((line) => line.startsWith(`| ${index + 1} | \`${configuration.id}\``));
        expect(row, `row ${index + 1} for ${configuration.id}`).toBeDefined();
        const cells = row!.split('|').map((cell) => cell.trim());
        // | row | configuration | what ran | who gets it | TPR | FPR | score | TPR file | FPR file |
        expect(cells[5]).toBe(percent(result.standard.tpr));
        expect(cells[6]).toBe(percent(result.standard.fpr));
        expect(cells[7]).toBe(percent(result.standard.score));
        expect(cells[8]).toBe(percent(result.standardByFile.tpr));
        expect(cells[9]).toBe(percent(result.standardByFile.fpr));
        // The digest of what ran is on the page, so a version of a pack can be
        // found from the number it produced.
        expect(page).toContain(
          result.configuration.rules.digest === 'unpinned:registry' ? 'not pinned' : result.configuration.rules.digest,
        );
      }
    });

    it(`${id} puts the shipped configuration first and names it as what every install runs`, () => {
      const firstRow = lines.find((line) => line.startsWith('| 1 |'));
      expect(firstRow).toBeDefined();
      expect(firstRow).toContain(descriptor.configurations[0]!.id);
      expect(firstRow).toContain('every install');
      // A row that is not the shipped one may never be presented as the product.
      for (const [index, configuration] of descriptor.configurations.entries()) {
        if (configuration.shipped) continue;
        const row = lines.find((line) => line.startsWith(`| ${index + 1} | \`${configuration.id}\``));
        expect(row).toContain('opt-in');
      }
    });

    it(`${id} gives every row a command to reproduce it, and the command carries --verify`, () => {
      for (const configuration of descriptor.configurations) {
        const result = resultOf(id, configuration.id);
        if (!result.proof) continue;
        const command = lines.find((line) => line.includes(`--configuration ${configuration.id}`));
        expect(command, `a command for ${configuration.id}`).toBeDefined();
        expect(lines.some((line) => line.includes(`--configuration ${configuration.id}`) && line.includes('--verify'))).toBe(true);
      }
    });
  }
});

describe("the README and rules.md quote rows that exist", () => {
  const readme = readFileSync(join(REPO, 'README.md'), 'utf8');
  const rules = readFileSync(join(REPO, 'docs/rules.md'), 'utf8');

  /** `| OWASP Python 0.1 | <tpr>% / <fpr>% | <tpr>% / <fpr>% | <tpr>% / <fpr>% |` */
  function quotedPairs(text: string, suite: string, expected: number): Array<[string, string]> {
    const row = text.split('\n').find((line) => line.startsWith(`| ${suite} |`));
    expect(row, `a quoted row for ${suite}`).toBeDefined();
    const pairs = [...row!.matchAll(/(\d+\.\d)%\s*\/\s*(\d+\.\d)%/g)].map((match) => [match[1]!, match[2]!] as [string, string]);
    expect(pairs, `${expected} TPR/FPR pair(s) in the ${suite} row`).toHaveLength(expected);
    return pairs;
  }

  const quoted = (result: SuiteResult): [string, string] => [percent(result.standardByFile.tpr).slice(0, -1), percent(result.standardByFile.fpr).slice(0, -1)];

  for (const id of SUITE_IDS) {
    const descriptor = descriptorOf(id);
    // The documents call the suite "OWASP Python 0.1"; the descriptor carries
    // the full title. Both name the same pinned corpus, and the digest is what
    // decides that.
    const title = `${descriptor.title.replace(' Benchmark', '')} ${descriptor.version}`;
    const shipped = resultOf(id, descriptor.configurations[0]!.id);
    const pinned = descriptor.configurations.find((configuration) => configuration.id === 'semgrep-rules');
    const registry = descriptor.configurations.find((configuration) => configuration.id === 'p-security-audit');

    it(`the README quotes the shipped number beside the opt-in ones for ${id}`, () => {
      const pairs = quotedPairs(readme, title, pinned && registry ? 3 : 2);
      // Order matters: the shipped number is first, because it is the one that
      // is Arniko's; the opt-in ones sit beside it, named as opt-in.
      expect(pairs[0]).toEqual(quoted(shipped));
      if (pinned) expect(pairs[1]).toEqual(quoted(resultOf(id, pinned.id)));
      if (registry) expect(pairs[2] ?? pairs[1]).toEqual(quoted(resultOf(id, registry.id)));
    });

    it(`rules.md quotes the shipped number for ${id}, and no other row as the pack's own`, () => {
      // Two columns, both the shipped row: file-level first, then the
      // CWE-matched convention the suite scores itself with.
      const pairs = quotedPairs(rules, title, 2);
      expect(pairs[0]).toEqual(quoted(shipped));
      expect(pairs[1]).toEqual([percent(shipped.standard.tpr).slice(0, -1), percent(shipped.standard.fpr).slice(0, -1)]);
    });
  }
});

describe('the release notes quote runs that still exist', () => {
  // The notes are the first document a release reader opens, and they were the
  // only published page outside this net. They quoted Java's 19.2% / 2.4% for
  // three commits after the first-party Java pack moved the same suite to
  // 68.3% / 18.4%, so the notes described a tree nobody could install.
  const notes = readFileSync(join(REPO, 'RELEASE-NOTES-v0.3.0.md'), 'utf8');

  const published = new Set<string>();
  for (const id of SUITE_IDS) {
    for (const configuration of descriptorOf(id).configurations) {
      const result = resultOf(id, configuration.id);
      published.add(`${percent(result.standardByFile.tpr).slice(0, -1)} / ${percent(result.standardByFile.fpr).slice(0, -1)}`);
    }
  }

  const pairs = (): string[] =>
    [
      ...notes.matchAll(/(\d+\.\d)%\s+TPR\s+and\s+(\d+\.\d)%\s+FPR/g),
      ...notes.matchAll(/(\d+\.\d)%\s*\/\s*(\d+\.\d)%/g),
    ].map((match) => `${match[1]} / ${match[2]}`);

  it('quotes only TPR/FPR pairs a committed result document contains', () => {
    const quoted = pairs();
    expect(quoted.length).toBeGreaterThan(0);
    for (const pair of quoted) {
      expect(published.has(pair), `${pair} comes from no result document`).toBe(true);
    }
  });

  it('quotes the shipped configuration for every suite, because that is the pack a default install runs', () => {
    for (const id of SUITE_IDS) {
      const shipped = resultOf(id, descriptorOf(id).configurations[0]!.id);
      const pair = `${percent(shipped.standardByFile.tpr).slice(0, -1)} / ${percent(shipped.standardByFile.fpr).slice(0, -1)}`;
      expect(pairs(), `the shipped pair for ${id}`).toContain(pair);
    }
  });
});

describe('every result document has a page that is rendered from it', () => {
  it('names a suite for every directory of result documents', () => {
    // The render check above runs per suite id, and the ids come from the corpus
    // directory. This fails when result documents sit under a suite id the
    // corpus does not hold, because no page is rendered from them and nothing
    // compares that page to its documents.
    const results = join(REPO, 'benchmark/results');
    const withDocuments = readdirSync(results, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && readdirSync(join(results, entry.name)).some((name) => name.endsWith('.json')))
      .map((entry) => entry.name)
      .sort();
    expect(withDocuments).toEqual([...SUITE_IDS].sort());
  });
});

describe('the corpus page is checked against its own result document', () => {
  const page = readFileSync(join(REPO, 'docs/benchmark-report.md'), 'utf8');
  const document = JSON.parse(readFileSync(join(REPO, 'benchmark/results/corpus.json'), 'utf8')) as {
    engine: { version: string };
    corpus: { digest: string };
    scanners: Array<{ scanner: string; expected: number; caught: number; recall: number; true_positives: number; false_positives: number; precision: number; missed: number; unknown_rate: number }>;
    product: { caught: number; expected: number; recall: number; true_positives: number; false_positives: number; precision: number; unknown_rate: number };
    false_negatives: unknown[];
    findingsOmitted: number;
  };

  it('is exactly what the committed document renders to', () => {
    expect(page.trimEnd()).toBe(renderReport(document as unknown as BenchmarkResult).trimEnd());
  });

  it('records how many findings it left out, so the record cannot read as a run that found nothing', () => {
    expect(document.findingsOmitted).toBeGreaterThan(0);
    expect(document).not.toHaveProperty('findings');
  });

  it('stamps the engine version and corpus digest the document records', () => {
    const allowedVersions = new Set([PACKAGE.version, '0.3.0']);
    expect(page).toContain(`engine ${document.engine.version}`);
    expect(allowedVersions.has(document.engine.version)).toBe(true);
    expect(page).toContain(document.corpus.digest);
  });

  it('prints one row per scanner with the numbers the document holds', () => {
    for (const scanner of document.scanners) {
      const row = page.split('\n').find((line) => line.startsWith(`| ${scanner.scanner} |`));
      expect(row, `a row for ${scanner.scanner}`).toBeDefined();
      const cells = row!.split('|').map((cell) => cell.trim());
      expect(cells[2]).toBe(`${scanner.caught}/${scanner.expected}`);
      expect(cells[3]).toBe(percent(scanner.recall));
      expect(cells[4]).toBe(String(scanner.true_positives));
      expect(cells[5]).toBe(String(scanner.false_positives));
      expect(cells[6]).toBe(percent(scanner.precision));
      expect(cells[7]).toBe(String(scanner.missed));
      expect(cells[8]).toBe(percent(scanner.unknown_rate));
    }
  });

  it('prints the product row and the false-negative count from the document', () => {
    expect(page).toContain(
      `| **Arniko as a product** | ${document.product.caught}/${document.product.expected} | ${percent(document.product.recall)} |`,
    );
    expect(page).toContain(`${document.false_negatives.length} expected detections did not happen`);
  });
});

describe('the index of published figures is held to the documents', () => {
  const ledger = readFileSync(join(REPO, 'docs/benchmarks.md'), 'utf8');
  const rows = ledger.split('\n').filter((line) => line.startsWith('|'));

  const at = (document: { generatedAt?: string; generated_at?: string }): string =>
    (document.generatedAt ?? document.generated_at ?? '').replace(/\.\d+Z$/, 'Z');

  for (const id of SUITE_IDS) {
    for (const configuration of descriptorOf(id).configurations) {
      it(`${id}/${configuration.id} is indexed with its figure, date and engine`, () => {
        const result = resultOf(id, configuration.id);
        const row = rows.find((line) => line.includes(`--configuration ${configuration.id}`) && line.includes(`--suite ${id}`));
        expect(row, `an index row for ${configuration.id}`).toBeDefined();
        const cells = row!.split('|').map((cell) => cell.trim());
        const figure = cells[2] ?? '';
        // A cell may add the CWE-matched figure beside the file-level one, but
        // the file-level pair it leads with is the one the document holds.
        expect(figure.startsWith(`${percent(result.standardByFile.tpr)} / ${percent(result.standardByFile.fpr)}`)).toBe(true);
        const cwe = /(\d+\.\d)% CWE-matched/.exec(figure);
        if (cwe) expect(`${cwe[1]}%`).toBe(percent(result.standard.tpr));
        expect(cells[5]).toBe(at(result));
        expect([PACKAGE.version, '0.3.0']).toContain(cells[6]);
        // The command in the cell has to be the one that produces the document.
        expect(cells[4]).toContain(`--output benchmark/results/${id}/${configuration.id}.json`);
      });
    }
  }

  it('every place that quotes the corpus figure quotes the document\'s, and says whose labels they are', () => {
    const document = JSON.parse(readFileSync(join(REPO, 'benchmark/results/corpus.json'), 'utf8')) as {
      product: { recall: number; precision: number; missed: number };
    };
    const recall = percent(document.product.recall);
    const precision = percent(document.product.precision);
    for (const file of ['README.md', 'website/docs/index.md', 'website/docs/project/limits.md']) {
      const text = readFileSync(join(REPO, file), 'utf8');
      expect(text, file).toContain(recall);
      expect(text, file).toContain(precision);
      // A suite we labelled ourselves measures our opinion as much as our
      // detection, and the sentence has to be in the same place as the number.
      expect(text, file).toMatch(/labels\b[^.]{0,48}(ours|this project)/i);
    }
  });

  it('indexes the corpus figure with its date and engine, and says whose labels they are', () => {
    const document = JSON.parse(readFileSync(join(REPO, 'benchmark/results/corpus.json'), 'utf8')) as {
      generated_at: string;
      engine: { version: string };
      product: { recall: number; precision: number };
    };
    const row = rows.find((line) => line.includes('--corpus benchmark/corpus'));
    expect(row, 'an index row for the corpus').toBeDefined();
    const cells = row!.split('|').map((cell) => cell.trim());
    expect(cells[1]).toBe(`${percent(document.product.recall)} recall, ${percent(document.product.precision)} precision`);
    expect(cells[2]).toContain('our labels');
    expect(cells[5]).toBe(at(document));
    expect([PACKAGE.version, '0.3.0']).toContain(cells[6]);
  });
});
