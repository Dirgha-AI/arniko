/**
 * Every published number names the configuration that produced it, and a number
 * the maintainer withdrew is published nowhere.
 *
 * The first defect this file stopped: `docs/benchmark-owasp-java.md` published a
 * TPR figure that came from a `semgrep-rules` pack plus a pack committed in
 * `benchmark/rules/`, with nothing saying which was which. The second, on
 * 22 December 2026: those figures were withdrawn, and the pages, the README, the
 * rule-pack document, the release notes and the analyses had to stop quoting
 * them while the runs stayed committed as a record.
 *
 * So these are not shape assertions. Each one fails if a page quotes a number
 * its result document does not contain, if a withdrawn figure reappears in
 * published copy, or if the configuration a default install runs stops being the
 * first row of its descriptor.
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

/**
 * The figures withdrawn on 22 December 2026.
 *
 * They are listed here as strings rather than derived from the documents,
 * because the point of the list is that it outlives the documents: the runs stay
 * committed as a record, the numbers are not published, and a page that quotes
 * one of them is a defect even though a result document still holds it. The
 * file-level pairs of every committed document are withheld with them, and the
 * assertions below derive those from the documents so a new run cannot quietly
 * reintroduce the convention.
 */
const WITHDRAWN = [
  '59.3', '15.8', '42.9', '30.2', '68.3', '18.4', '19.2', '93.9', '93.8',
  '23.2', '32.3', '23.4', '93.4', '17.7',
];

/**
 * Figures the maintainer has not ruled on (28 December 2026).
 *
 * They stay off published copy even where a fresh committed run reproduces
 * them: the OWASP Java 1.2 `semgrep-rules` false-positive rate and the
 * `semgrep-rules-with-benchmark-crypto` pair. A row that would print one
 * publishes its true-positive rate only and says the false-positive rate is
 * withheld.
 */
const HELD = ['93.8', '23.2'];

function isHeld(figure: string): boolean {
  return HELD.includes(figure.replace('%', ''));
}

/**
 * A run committed after the withdrawal is a fresh measurement with its own
 * provenance. A figure it reproduces is no longer only a withdrawn number: it
 * is a number a committed run produced, and the index and the suite page may
 * quote it beside that run. The figures no fresh run reproduces stay withheld.
 */
const WITHDRAWN_AT = '2026-12-22T00:00:00Z';

function isFresh(result: SuiteResult): boolean {
  return result.generatedAt > WITHDRAWN_AT;
}

function figuresOf(result: SuiteResult): string[] {
  // Only the CWE-matched convention is citable. The file-level figures stay
  // withdrawn even when a fresh run reproduces them, so they never unblock a
  // withdrawn number in published copy.
  const out: string[] = [];
  for (const value of [result.standard.tpr, result.standard.fpr, result.standard.precision, result.standard.score]) {
    if (value !== null && value !== undefined) out.push(percent(value).replace('%', ''));
  }
  return out;
}

const FRESH_FIGURES = new Set<string>();
for (const id of SUITE_IDS) {
  for (const configuration of descriptorOf(id).configurations) {
    const result = resultOf(id, configuration.id);
    if (isFresh(result)) for (const figure of figuresOf(result)) FRESH_FIGURES.add(figure);
  }
}

const STILL_WITHDRAWN = WITHDRAWN.filter((figure) => !FRESH_FIGURES.has(figure));

/** Every `arniko benchmark` command in a fenced code block, with its line continuations joined. */
function commandsIn(text: string): string[] {
  return text
    .split('```')
    .filter((_, index) => index % 2 === 1)
    .flatMap((block) => block.replace(/\\\n\s*/g, ' ').split('\n'))
    .map((line) => line.trim())
    .filter((line) => line.includes('arniko benchmark'));
}

/** True when `text` states `figure` as a percentage, and not as part of a longer number. */
function quotes(text: string, figure: string): boolean {
  return new RegExp(`(^|[^\\d.])${figure.replace('.', '\\.')}%`).test(text);
}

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
          { id: 'arniko-python-web', version: '1.2.0', path: 'rules/python-web/python-web.yml' },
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
      // Historical artifacts keep the engine version they were recorded under:
      // the 2026-11-24 pilot runs at 0.3.0 and the 2026-12-24 re-runs at 0.2.2.
      const allowedVersions = new Set([PACKAGE.version, '0.3.1', '0.3.0', '0.2.2']);
      for (const configuration of descriptor.configurations) {
        expect(allowedVersions.has(resultOf(id, configuration.id).engine.version)).toBe(true);
      }
    });
  }
});

/**
 * The result documents have to describe the runs they claim to be.
 *
 * These three checks lived inside the page-render block and outlived its removal:
 * a document that records an absolute path from a build machine, or a rule source
 * its descriptor does not name, or a digest that does not recompute from the pack
 * in this tree, is not a record of the run the index cites.
 */
describe('a result document describes the run it claims to be', () => {
  for (const id of SUITE_IDS) {
    const descriptor = descriptorOf(id);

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
  }
});

/**
 * The suite page is a record page now, not a rendered table.
 *
 * On 22 December 2026 the maintainer withdrew the file-level figures these pages
 * rendered, so each page states the withdrawal and carries only the CWE-matched
 * figure the index publishes. These assertions hold the page to the documents that
 * remain — corpus pin, digest, engine version, date, one configuration named per
 * document — and to the withdrawal: no figure from the withdrawn set, and no
 * file-level pair from any committed run, which is the convention that was
 * withdrawn.
 */
describe('the suite page states what is citable and what is withdrawn', () => {
  for (const id of SUITE_IDS) {
    const descriptor = descriptorOf(id);
    const page = readFileSync(join(REPO, 'docs', `benchmark-${id}.md`), 'utf8');

    it(`${id} names the corpus pin, its digest and every configuration its documents hold`, () => {
      const first = resultOf(id, descriptor.configurations[0]!.id);
      expect(page).toContain(first.suite.digest);
      expect(page).toContain(first.suite.source);
      for (const configuration of descriptor.configurations) {
        expect(page, `${configuration.id} on the page`).toContain(configuration.id);
      }
    });

    it(`${id} names the dates and the engine version its documents record`, () => {
      const results = descriptor.configurations.map((configuration) => resultOf(id, configuration.id));
      const allowedVersions = new Set([PACKAGE.version, '0.3.1', '0.3.0', '0.2.2']);
      for (const result of results) {
        expect(page).toContain(`benchmark/results/${id}`);
        expect(allowedVersions.has(result.engine.version)).toBe(true);
      }
      const times = results.map((result) => result.generatedAt).sort();
      expect(page).toContain(times[0]!.slice(0, 13));
      expect(page).toContain(times[times.length - 1]!.slice(0, 13));
      expect(page).toContain(results[0]!.engine.version);
    });

    it(`${id} is rendered from its committed documents when it carries the rendered table`, () => {
      if (!page.includes('## Which configuration produced which number')) return;
      const results = descriptor.configurations.map((configuration) => resultOf(id, configuration.id));
      expect(page.trimEnd()).toBe(renderSuiteReport(results).trimEnd());
    });

    it(`${id} quotes the figure the index publishes, at the convention it was measured`, () => {
      const ledger = readFileSync(join(REPO, 'docs/benchmarks.md'), 'utf8');
      const suiteRows = ledger.split('\n').filter((line) => line.startsWith('|') && line.includes(`--suite ${id}`));
      expect(suiteRows.length, `citable rows for ${id}`).toBeGreaterThan(0);
      for (const row of suiteRows) {
        const configurationId = /--configuration ([^\s`]+)/.exec(row)?.[1];
        expect(configurationId, `a configuration in the row: ${row.slice(0, 80)}`).toBeDefined();
        const result = resultOf(id, configurationId!);
        const tpr = percent(result.standard.tpr);
        const fpr = percent(result.standard.fpr);
        const renderedRow = page
          .split('\n')
          .find((line) => line.startsWith('|') && line.includes(`\`${configurationId}\``) && line.includes('|'));
        // A missing row fails: a prose fallback could force a held FPR into print.
        expect(renderedRow, `${configurationId} row on the page`).toBeDefined();
        expect(renderedRow!, `${configurationId} row on the page`).toContain(tpr);
        if (isHeld(fpr)) {
          expect(renderedRow!, `${configurationId} row on the page`).toContain('withheld');
          expect(quotes(renderedRow!, fpr), `${configurationId} row states the held FPR`).toBe(false);
        } else {
          expect(renderedRow!, `${configurationId} row on the page`).toContain(fpr);
        }
      }
      for (const figure of STILL_WITHDRAWN) expect(quotes(page, figure), `the page states ${figure}%`).toBe(false);
      for (const figure of HELD) expect(quotes(page, figure), `the page states ${figure}%`).toBe(false);
    });

    it(`${id} publishes no file-level pair from any committed run`, () => {
      for (const configuration of descriptor.configurations) {
        const result = resultOf(id, configuration.id);
        const pair = `${percent(result.standardByFile.tpr)} / ${percent(result.standardByFile.fpr)}`;
        expect(page, `${configuration.id}'s file-level pair`).not.toContain(pair);
      }
    });

    it(`${id} gives the command that brings the table back`, () => {
      const command = commandsIn(page).find((line) => line.includes(`--suite ${id}`));
      expect(command, `a re-run command for ${id}`).toBeDefined();
      expect(command).toContain('--all-configurations');
      expect(command).toContain('--verify');
      expect(command).toContain(`--report docs/benchmark-${id}.md`);
    });
  }
});

describe('the README points at the index instead of tabulating figures', () => {
  const readme = readFileSync(join(REPO, 'README.md'), 'utf8');
  const rules = readFileSync(join(REPO, 'docs/rules.md'), 'utf8');

  it('sends a reader to the index for every benchmark figure', () => {
    expect(readme).toContain('docs/benchmarks.md');
    expect(rules).toContain('benchmarks.md');
  });

  it('quotes no figure from the withdrawn set', () => {
    for (const figure of WITHDRAWN) {
      expect(quotes(readme, figure), `README states ${figure}%`).toBe(false);
      expect(quotes(rules, figure), `rules.md states ${figure}%`).toBe(false);
    }
    for (const figure of HELD) {
      expect(quotes(readme, figure), `README states ${figure}%`).toBe(false);
      expect(quotes(rules, figure), `rules.md states ${figure}%`).toBe(false);
    }
  });

  it('quotes no file-level pair, which is the convention that was withdrawn', () => {
    for (const id of SUITE_IDS) {
      for (const configuration of descriptorOf(id).configurations) {
        const result = resultOf(id, configuration.id);
        const pair = `${percent(result.standardByFile.tpr)} / ${percent(result.standardByFile.fpr)}`;
        expect(readme, `${id}/${configuration.id} in the README`).not.toContain(pair);
        expect(rules, `${id}/${configuration.id} in rules.md`).not.toContain(pair);
      }
    }
  });
});

describe('the documents that carried the table quote none of it', () => {
  // The release notes, the handoff and the analysis each published a row of
  // the withdrawn table. They are the pages a reader reaches from a README or a
  // funder's link, so the withdrawal has to hold there too, not only on the index.
  const files = [
    'RELEASE-NOTES-v0.3.0.md',
    'RELEASE-NOTES-v0.3.1.md',
    'HANDOFF.md',
    'docs/java-first-party-recall.md',
    // The rest of the pages a reader or a funder reaches without an account.
    // This list is hand-written: a page added under docs/ is only guarded once
    // it is named here, which is why the index and its companions are listed.
    // The index itself is held by the describe block below: a withdrawn figure
    // may appear there only in a citable row backed by a fresh committed run.
    'docs/benchmark-suites.md',
    'docs/benchmark-report.md',
    'LAUNCH.md',
    'GLOSSARY.md',
    'AUDIT-2026-11-26.md',
  ];

  for (const file of files) {
    it(`${file} carries no figure from the withdrawn set`, () => {
      const text = readFileSync(join(REPO, file), 'utf8');
      for (const figure of WITHDRAWN) {
        expect(quotes(text, figure), `${file} states ${figure}%`).toBe(false);
      }
      for (const figure of HELD) {
        expect(quotes(text, figure), `${file} states ${figure}%`).toBe(false);
      }
    });
  }

  it('the release notes still say where a published figure lives', () => {
    for (const notes of ['RELEASE-NOTES-v0.3.0.md', 'RELEASE-NOTES-v0.3.1.md']) {
      expect(readFileSync(join(REPO, notes), 'utf8')).toContain('docs/benchmarks.md');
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
    const allowedVersions = new Set([PACKAGE.version, '0.3.1', '0.3.0', '0.2.2']);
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

  it('publishes no figure from the withdrawn set, except one a fresh committed run reproduces', () => {
    for (const figure of STILL_WITHDRAWN) expect(quotes(ledger, figure), `the index states ${figure}%`).toBe(false);
    for (const figure of HELD) expect(quotes(ledger, figure), `the index states ${figure}%`).toBe(false);
    for (const figure of WITHDRAWN) {
      if (!quotes(ledger, figure)) continue;
      const backed = rows
        .filter((line) => line.includes('arniko benchmark --suite') && quotes(line, figure))
        .map((line) => /--output (benchmark\/results\/[^\s`]+)/.exec(line)?.[1])
        .filter((path): path is string => Boolean(path))
        .map((path) => JSON.parse(readFileSync(join(REPO, path), 'utf8')) as SuiteResult)
        .some((document) => isFresh(document));
      expect(backed, `the index states ${figure}% without a fresh committed run behind it`).toBe(true);
    }
    for (const id of SUITE_IDS) {
      for (const configuration of descriptorOf(id).configurations) {
        const result = resultOf(id, configuration.id);
        const pair = `${percent(result.standardByFile.tpr)} / ${percent(result.standardByFile.fpr)}`;
        expect(ledger, `${id}/${configuration.id} file-level pair`).not.toContain(pair);
      }
    }
  });

  it('gives every row it does publish the document, date and engine that produced it', () => {
    const citable = rows.filter((line) => line.includes('arniko benchmark --suite'));
    expect(citable.length).toBeGreaterThan(0);
    for (const row of citable) {
      // | figure | corpus | rule configuration | command | date | engine | record |
      const cells = row.split('|').map((cell) => cell.trim());
      const path = /--output (benchmark\/results\/[^\s`]+)/.exec(row)?.[1];
      expect(path, `an output path in the row: ${cells[1]}`).toBeDefined();
      const document = JSON.parse(readFileSync(join(REPO, path!), 'utf8')) as SuiteResult;
      // A published figure is the CWE-matched one, beside the words that name
      // the convention it was measured under. A held false-positive rate is
      // withheld, never printed.
      const tpr = percent(document.standard.tpr);
      const fpr = percent(document.standard.fpr);
      expect(cells[1]).toContain(`${tpr} TPR`);
      if (isHeld(fpr)) {
        expect(cells[1], `the held FPR for ${document.configuration.id}`).toContain('FPR withheld');
        expect(quotes(cells[1]!, fpr), `the held FPR for ${document.configuration.id}`).toBe(false);
      } else {
        expect(cells[1]).toContain(`${tpr} TPR / ${fpr} FPR`);
      }
      expect(cells[1]).toContain('CWE-matched');
      expect(cells[4]).toContain(`--configuration ${document.configuration.id}`);
      expect(cells[5]).toBe(at(document));
      expect(cells[6]).toBe(document.engine.version);
    }
  });

  it('accounts for every configuration a descriptor publishes, whether it is cited or withheld', () => {
    // A configuration that simply disappears from the index is the failure this
    // catches: the run is still committed, so a reader can still find it, and the
    // index has to say what happened to its number.
    for (const id of SUITE_IDS) {
      for (const configuration of descriptorOf(id).configurations) {
        expect(ledger, `${id}/${configuration.id} in the index`).toContain(configuration.id);
      }
    }
  });

  it("every place that quotes the corpus figure quotes the document's, and says whose labels they are", () => {
    const document = JSON.parse(readFileSync(join(REPO, 'benchmark/results/corpus.json'), 'utf8')) as {
      product: { recall: number; precision: number; missed: number };
    };
    const recall = percent(document.product.recall);
    const precision = percent(document.product.precision);
    for (const file of ['website/docs/index.md', 'website/docs/project/limits.md']) {
      const text = readFileSync(join(REPO, file), 'utf8');
      expect(text, file).toContain(recall);
      expect(text, file).toContain(precision);
      // A suite we labelled ourselves measures our opinion as much as our
      // detection, and the sentence has to be in the same place as the number.
      expect(text, file).toMatch(/labels\b[^.\n]{0,80}(ours|this project)/i);
    }
    // The README points at the index and quotes no corpus figure. If one is
    // added back, it has to match the document and say whose labels they are.
    const readme = readFileSync(join(REPO, 'README.md'), 'utf8');
    if (readme.includes(recall) || readme.includes(precision)) {
      expect(readme, 'README.md').toContain(recall);
      expect(readme, 'README.md').toContain(precision);
      expect(readme, 'README.md').toMatch(/labels\b[^.\n]{0,80}(ours|this project)/i);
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
    expect(cells[6]).toBe(document.engine.version);
  });
});
