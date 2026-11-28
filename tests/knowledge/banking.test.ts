/**
 * The banking graph: the loader refuses the wrong sector, Brama decides from
 * fields it read, and the annotation keeps three answers apart.
 *
 * Each case here names a defect the crew has shipped before in another module:
 * a record from the wrong vocabulary read as if it belonged, a class derived
 * from a field the rule never read, and a graph that failed to load looking
 * like a repository the graph does not hold.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadCorpus, parseRecord } from '../../src/knowledge/corpus.js';
import { identifyRepository } from '../../src/knowledge/identity.js';
import { bundledGraphDir, resolveGraphDir } from '../../src/knowledge/graph-location.js';
import { BANKING_PROFILE, ENERGY_PROFILE, profileForSchema } from '../../src/knowledge/sector.js';
import { BANKING_IMPACT_CLASSES, BRAMA_VERSION, evaluate } from '../../src/knowledge/banking-rules.js';
import { annotateScan } from '../../src/knowledge/banking.js';
import { writeCheckout } from './helpers.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

/** A record shaped like `arniko.banking-repo/1`, for tests that need one. */
function bankingRecord(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: 'arniko.banking-repo/1',
    sector: 'banking',
    id: 'acme/ledger',
    name: 'ledger',
    url: 'https://github.com/acme/ledger',
    layer: 'core-banking',
    role: 'a double-entry ledger for account balances',
    functions: ['ledger-posting'],
    licence: { spdx: 'Apache-2.0', file: 'LICENSE', sha256: null, fetched_from: null, state: 'verified' },
    language: { value: 'Go', basis: 'direct', source: 'census at abc: 40 of 40 files end in .go', rationale: null },
    operator_use: {
      value: 'posting balances for retail accounts',
      basis: 'inferred',
      source: null,
      rationale: 'summarised from the README',
    },
    operator_deployed: {
      value: 'documented',
      basis: 'documented',
      source: 'README: "used in production by a retail bank"',
      rationale: null,
    },
    standards: [{ key: 'iso-20022', occurrences: 4, example: 'docs/messages.md', basis: 'direct' }],
    trust_boundary: {
      value: 'core-ledger',
      basis: 'inferred',
      source: null,
      rationale: 'the project writes balances and nothing else',
    },
    failure_consequence: {
      value: 'a compromised process can post a balance the bank cannot distinguish from a real one',
      basis: 'inferred',
      source: null,
      rationale: 'follows from the boundary',
    },
    dependencies: null,
    aliases: [],
    head_sha: '0'.repeat(40),
    read_at: '2026-11-24',
    ...overrides,
  };
}

function writeBankingGraph(records: Record<string, unknown>[], extra: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-banking-'));
  for (const record of records) {
    const id = String(record.id).replace(/[^a-z0-9.-]+/gi, '-');
    writeFileSync(join(dir, `${id}.json`), JSON.stringify(record, null, 2));
  }
  for (const [name, body] of Object.entries(extra)) writeFileSync(join(dir, name), body);
  return dir;
}

function finding(overrides: Record<string, unknown> = {}) {
  return {
    id: 'fnd_1',
    cwe: 'CWE-89',
    category: 'injection',
    severity: 'high',
    state: 'reachable',
    title: 'SQL injection in posting path',
    scanner: 'opengrep',
    ...overrides,
  };
}

/** Build a corpus whose single record is `overrides` applied to the base. */
function corpusOf(overrides: Record<string, unknown> = {}) {
  const dir = writeBankingGraph([bankingRecord(overrides)]);
  const result = loadCorpus(dir, BANKING_PROFILE);
  expect(result.loaded).toBe(true);
  return result.corpus!;
}

describe('sector profiles', () => {
  it('maps each record schema to its own sector', () => {
    expect(profileForSchema('arniko.energy-repo/1')).toBe(ENERGY_PROFILE);
    expect(profileForSchema('arniko.banking-repo/1')).toBe(BANKING_PROFILE);
    expect(profileForSchema('arniko.banking-repo/2')).toBeNull();
  });

  it('does not share a layer vocabulary between sectors', () => {
    const shared = BANKING_PROFILE.layers.filter((l) => ENERGY_PROFILE.layers.includes(l));
    expect(shared).toEqual([]);
  });
});

describe('loading a banking graph', () => {
  it('reads a banking record and keeps every concluded field with its basis', () => {
    const corpus = corpusOf();
    const record = corpus.records.get('acme/ledger');
    expect(record?.trust_boundary.value).toBe('core-ledger');
    expect(record?.trust_boundary.basis).toBe('inferred');
  });

  it('refuses an energy record in the banking graph, by schema', () => {
    const dir = writeBankingGraph([{ ...bankingRecord(), schema: 'arniko.energy-repo/1' }]);
    const result = loadCorpus(dir, BANKING_PROFILE);
    expect(result.loaded).toBe(false);
    expect(result.issues[0]?.reason).toContain('expected arniko.banking-repo/1');
  });

  it('refuses a record whose sector field disagrees with the profile', () => {
    const dir = writeBankingGraph([{ ...bankingRecord(), sector: 'energy' }]);
    const result = loadCorpus(dir, BANKING_PROFILE);
    expect(result.loaded).toBe(false);
    expect(result.issues[0]?.reason).toContain('sector is energy');
  });

  it('refuses a banking layer in the energy profile', () => {
    const record: Record<string, unknown> = { ...bankingRecord(), schema: 'arniko.energy-repo/1' };
    delete record.sector;
    expect(() => parseRecord(record, 'x.json', ENERGY_PROFILE)).toThrow(/layer is core-banking/);
  });

  it('refuses a boundary outside the banking vocabulary', () => {
    const dir = writeBankingGraph([
      { ...bankingRecord(), trust_boundary: { value: 'ot-to-it', basis: 'inferred', source: null, rationale: 'x' } },
    ]);
    const result = loadCorpus(dir, BANKING_PROFILE);
    expect(result.loaded).toBe(false);
    expect(result.issues[0]?.reason).toContain('not one of cardholder-data-environment');
  });

  it('refuses a claimed basis with neither a source nor a rationale', () => {
    const dir = writeBankingGraph([
      { ...bankingRecord(), trust_boundary: { value: 'core-ledger', basis: 'documented', source: null, rationale: null } },
    ]);
    const result = loadCorpus(dir, BANKING_PROFILE);
    expect(result.loaded).toBe(false);
    expect(result.issues[0]?.reason).toContain('neither a source nor a rationale');
  });

  it('refuses basis unknown carrying a value', () => {
    const dir = writeBankingGraph([
      { ...bankingRecord(), trust_boundary: { value: 'core-ledger', basis: 'unknown', source: null, rationale: null } },
    ]);
    const result = loadCorpus(dir, BANKING_PROFILE);
    expect(result.loaded).toBe(false);
    expect(result.issues[0]?.reason).toContain('basis unknown but names');
  });

  it('does not load a directory of nothing, and says why', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-banking-empty-'));
    const result = loadCorpus(dir, BANKING_PROFILE);
    expect(result.loaded).toBe(false);
    expect(result.reason).toContain('no record files');
  });
});

describe('where the graph comes from', () => {
  it('resolves a flag before an environment variable before the shipped corpus', () => {
    expect(resolveGraphDir('banking', '/tmp/a', 'ARNIKO_BANKING_GRAPH', '/tmp/b').source).toBe('flag');
    expect(resolveGraphDir('banking', undefined, 'ARNIKO_BANKING_GRAPH', '/tmp/b').source).toBe('environment');
    const bundled = resolveGraphDir('banking', undefined, 'ARNIKO_BANKING_GRAPH', undefined);
    expect(bundled.source).toBe('bundled');
    expect(bundled.dir).toBe(bundledGraphDir('banking'));
  });

  it('ships both corpora inside the package', () => {
    for (const sector of ['banking', 'energy'] as const) {
      const result = loadCorpus(bundledGraphDir(sector), sector === 'banking' ? BANKING_PROFILE : ENERGY_PROFILE);
      expect(result.loaded, `${sector} corpus at ${bundledGraphDir(sector)}`).toBe(true);
      expect(result.corpus?.records.size ?? 0).toBeGreaterThan(50);
    }
  });

  it('reports a missing bundle as missing, and names the path it looked in', () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-no-bundle-'));
    const missing = resolveGraphDir('banking', undefined, 'ARNIKO_BANKING_GRAPH', undefined, root);
    expect(missing.source).toBe('none');
    expect(missing.dir).toBe(null);
    expect(missing.reason).toContain(join(root, 'data', 'banking-graph'));
  });
});

describe('Brama rules', () => {
  const cases: Array<[string, Record<string, unknown>, string, string]> = [
    [
      'cardholder data environment',
      { layer: 'card-issuing', trust_boundary: boundary('cardholder-data-environment', 'documented', 'src/pan.ts implements tokenisation') },
      'cardholder-data-exposure',
      'B3',
    ],
    [
      'authorisation path',
      { layer: 'payments-rails', trust_boundary: boundary('authorisation-path', 'documented', 'src/auth.ts sends 0100') },
      'payment-authorisation-integrity',
      'B4',
    ],
    [
      'clearing and settlement',
      { layer: 'payments-rails', trust_boundary: boundary('clearing-and-settlement', 'documented', 'src/ach.ts writes nacha files') },
      'clearing-and-settlement-integrity',
      'B5',
    ],
    [
      'core ledger',
      { layer: 'core-banking', trust_boundary: boundary('core-ledger', 'inferred', null, 'writes balances') },
      'core-ledger-integrity',
      'B6',
    ],
    [
      'market connectivity',
      { layer: 'trading-markets', trust_boundary: boundary('market-connectivity', 'documented', 'src/oms.ts speaks FIX 4.4') },
      'market-order-integrity',
      'B7',
    ],
    [
      'interbank messaging',
      { layer: 'financial-messaging', trust_boundary: boundary('interbank-messaging', 'documented', 'src/mt103.ts builds MT103') },
      'interbank-message-integrity',
      'B8',
    ],
    [
      'open banking edge',
      { layer: 'open-banking', trust_boundary: boundary('open-banking-edge', 'documented', 'src/consent.ts serves AIS') },
      'open-banking-consent-bypass',
      'B9',
    ],
    [
      'screening layer',
      { layer: 'risk-and-compliance', trust_boundary: boundary('inside-bank', 'inferred', null, 'runs inside the bank') },
      'sanctions-screening-integrity',
      'B10',
    ],
  ];

  function boundary(value: string, basis: string, source: string | null, rationale: string | null = null) {
    return { value, basis, source, rationale };
  }

  for (const [name, overrides, expected, rule] of cases) {
    it(`decides ${expected} from the ${name} boundary`, () => {
      const record = corpusOf(overrides).records.get('acme/ledger')!;
      const verdict = evaluate(finding(), record);
      expect(verdict.impactClass).toBe(expected);
      expect(verdict.rule).toBe(`${BRAMA_VERSION}#${rule}`);
      expect(verdict.controls.length).toBeGreaterThan(0);
      for (const control of verdict.controls) expect(control.source).toMatch(/^https:\/\//);
    });
  }

  it('names the field each verdict rests on, with its basis', () => {
    const record = corpusOf({
      trust_boundary: { value: 'core-ledger', basis: 'inferred', source: null, rationale: 'writes balances' },
    }).records.get('acme/ledger')!;
    const verdict = evaluate(finding(), record);
    const fields = verdict.evidence.map((e) => `${e.kind}:${e.field}`);
    expect(fields).toContain('graph-record:trust_boundary');
    expect(fields).toContain('finding:cwe');
    const boundaryEvidence = verdict.evidence.find((e) => e.field === 'trust_boundary');
    expect(boundaryEvidence?.basis).toBe('inferred');
  });

  it('caps confidence at medium when the boundary was inferred', () => {
    const record = corpusOf({
      trust_boundary: { value: 'core-ledger', basis: 'inferred', source: null, rationale: 'writes balances' },
    }).records.get('acme/ledger')!;
    expect(evaluate(finding({ state: 'exploitable' }), record).confidence).toBe('medium');
  });

  it('reaches high only when the state required execution and the fields were read', () => {
    const record = corpusOf({
      trust_boundary: { value: 'core-ledger', basis: 'documented', source: 'src/ledger.ts writes balances' },
    }).records.get('acme/ledger')!;
    expect(evaluate(finding({ state: 'exploitable' }), record).confidence).toBe('high');
    expect(evaluate(finding({ state: 'candidate' }), record).confidence).toBe('medium');
  });

  it('returns no class, with the reason, when the repository is not in the graph', () => {
    const verdict = evaluate(finding(), null);
    expect(verdict.impactClass).toBeNull();
    expect(verdict.undeterminedReason).toContain('not in the banking graph');
  });

  it('does not classify a weakness family it has no rule for', () => {
    const record = corpusOf().records.get('acme/ledger')!;
    const verdict = evaluate(finding({ cwe: 'CWE-9999' }), record);
    expect(verdict.impactClass).toBeNull();
    expect(verdict.undeterminedReason).toContain('not a weakness class Brama classifies');
  });

  it('does not classify a finding with no CWE', () => {
    const record = corpusOf().records.get('acme/ledger')!;
    const verdict = evaluate(finding({ cwe: null }), record);
    expect(verdict.impactClass).toBeNull();
    expect(verdict.undeterminedReason).toContain('no CWE');
  });

  it('says a project no one deploys has no operational consequence', () => {
    const record = corpusOf({
      operator_deployed: { value: 'no', basis: 'documented', source: 'README: "demo only"', rationale: null },
    }).records.get('acme/ledger')!;
    const verdict = evaluate(finding(), record);
    expect(verdict.impactClass).toBe('banking-context-only');
    expect(verdict.rule).toBe(`${BRAMA_VERSION}#B1`);
  });

  it('says an unknown deployment is unknown, rather than assuming one', () => {
    const record = corpusOf({
      operator_deployed: { value: 'unknown', basis: 'unknown', source: null, rationale: null },
    }).records.get('acme/ledger')!;
    const verdict = evaluate(finding(), record);
    expect(verdict.impactClass).toBe('banking-context-only');
    expect(verdict.rule).toBe(`${BRAMA_VERSION}#B2`);
  });

  it('reaches the supply-chain class from the dependency field, and says when it has none', () => {
    const record = corpusOf({
      dependencies: { file: 'go.sum', kind: 'lockfile', count: 12, sample: ['a', 'b'], truncated: false },
    }).records.get('acme/ledger')!;
    const verdict = evaluate(finding({ cwe: 'CWE-1104' }), record);
    expect(verdict.impactClass).toBe('supply-chain-into-payments');
    const deps = verdict.evidence.find((e) => e.field === 'dependencies');
    expect(deps?.value).toBe('12 entries from go.sum');
  });

  it('marks a missing dependency set as unknown, not as zero', () => {
    const record = corpusOf().records.get('acme/ledger')!;
    const verdict = evaluate(finding({ cwe: 'CWE-1104' }), record);
    const deps = verdict.evidence.find((e) => e.field === 'dependencies');
    expect(deps?.basis).toBe('unknown');
    expect(deps?.value).toBe('none recorded');
  });

  it('decides customer-data-exposure from a disclosure weakness on a movement boundary', () => {
    const record = corpusOf({
      trust_boundary: boundary('interbank-messaging', 'documented', 'src/mt103.ts builds MT103'),
    }).records.get('acme/ledger')!;
    const verdict = evaluate(finding({ cwe: 'CWE-200' }), record);
    expect(verdict.impactClass).toBe('customer-data-exposure');
    expect(verdict.rule).toBe(`${BRAMA_VERSION}#B12`);
  });

  it('decides financial-service-availability from an availability weakness on a movement boundary', () => {
    const record = corpusOf({
      trust_boundary: boundary('authorisation-path', 'documented', 'src/auth.ts sends 0100'),
    }).records.get('acme/ledger')!;
    const verdict = evaluate(finding({ cwe: 'CWE-400' }), record);
    expect(verdict.impactClass).toBe('financial-service-availability');
    expect(verdict.rule).toBe(`${BRAMA_VERSION}#B13`);
  });

  it('keeps every class in the set reachable by some record or another', () => {
    const reachable = new Set<string>();
    const samples: Array<Record<string, unknown>> = [
      { trust_boundary: boundary('cardholder-data-environment', 'documented', 'x') },
      { trust_boundary: boundary('authorisation-path', 'documented', 'x') },
      { trust_boundary: boundary('clearing-and-settlement', 'documented', 'x') },
      { trust_boundary: boundary('core-ledger', 'documented', 'x') },
      { trust_boundary: boundary('market-connectivity', 'documented', 'x') },
      { trust_boundary: boundary('interbank-messaging', 'documented', 'x') },
      { trust_boundary: boundary('open-banking-edge', 'documented', 'x') },
      { layer: 'risk-and-compliance', trust_boundary: boundary('inside-bank', 'documented', 'x') },
    ];
    const cwes = ['CWE-89', 'CWE-1104', 'CWE-200', 'CWE-400'];
    for (const overrides of samples) {
      const record = corpusOf(overrides).records.get('acme/ledger')!;
      for (const cwe of cwes) {
        const verdict = evaluate(finding({ cwe }), record);
        if (verdict.impactClass) reachable.add(verdict.impactClass);
      }
    }
    const expected = BANKING_IMPACT_CLASSES.filter((c) => c !== 'banking-context-only');
    for (const cls of expected) expect(reachable.has(cls)).toBe(true);
  });
});

describe('annotating a scan', () => {
  it('recognises the repository and carries the record fields into the verdict', () => {
    const corpus = corpusOf({
      trust_boundary: { value: 'core-ledger', basis: 'inferred', source: null, rationale: 'writes balances' },
    });
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/acme/ledger.git') });
    const doc = annotateScan([finding()], corpus, identity, { source: 'graph', now: () => new Date(0) });
    expect(doc.schema).toBe('arniko.banking/1');
    expect(doc.rules).toBe(BRAMA_VERSION);
    expect(doc.findings[0]?.recognised).toBe(true);
    expect(doc.findings[0]?.role).toBe('a double-entry ledger for account balances');
    expect(doc.findings[0]?.impactClass).toBe('core-ledger-integrity');
    expect(doc.summary.recognised).toBe(1);
  });

  it('reports a repository the graph loaded and does not hold as unrecognised', () => {
    const corpus = corpusOf();
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/other/repo.git') });
    const doc = annotateScan([finding()], corpus, identity, { source: 'graph', now: () => new Date(0) });
    expect(doc.corpus.loaded).toBe(true);
    expect(doc.findings[0]?.recognised).toBe(false);
    expect(doc.findings[0]?.unrecognisedReason).toContain('not in the banking graph');
    expect(doc.findings[0]?.impactClass).toBeNull();
    expect(doc.summary.unrecognised).toBe(1);
  });

  it('names the refused record when the graph loaded and one record failed validation', () => {
    const dir = writeBankingGraph([
      bankingRecord({ id: 'acme/other', url: 'https://github.com/acme/other' }),
      {
        ...bankingRecord({
          id: 'acme/ledger',
          trust_boundary: { value: 'core-ledger', basis: 'documented', source: null, rationale: null },
        }),
      },
    ]);
    const result = loadCorpus(dir, BANKING_PROFILE);
    expect(result.loaded).toBe(true);
    expect(result.issues).toHaveLength(1);
    const identity = identifyRepository(result.corpus, {
      root: writeCheckout('https://github.com/acme/ledger.git'),
    });
    const doc = annotateScan([finding()], result.corpus, identity, { source: 'graph', now: () => new Date(0) });
    const reason = doc.findings[0]?.unrecognisedReason ?? '';
    expect(reason).toContain('is not in the graph');
    expect(reason).toContain('failed validation');
    expect(reason).toContain('neither a source nor a rationale');
  });

  it('names the validation failure when the scanned repository record was refused', () => {
    const dir = writeBankingGraph(
      [{ ...bankingRecord(), trust_boundary: { value: 'core-ledger', basis: 'documented', source: null, rationale: null } }],
    );
    const result = loadCorpus(dir, BANKING_PROFILE);
    expect(result.loaded).toBe(false);
    const identity = identifyRepository(null, { root: writeCheckout('https://github.com/acme/ledger.git') });
    const doc = annotateScan([finding()], null, identity, {
      source: 'graph',
      now: () => new Date(0),
      corpusReason: result.reason,
    });
    expect(doc.corpus.reason).toContain('neither a source nor a rationale');
  });

  it('reports a graph that did not load as unavailable, which is a different fact', () => {
    const identity = identifyRepository(null, { root: writeCheckout('https://github.com/acme/ledger.git') });
    const doc = annotateScan([finding()], null, identity, { source: 'graph', now: () => new Date(0) });
    expect(doc.corpus.loaded).toBe(false);
    expect(doc.findings[0]?.unrecognisedReason).toContain('did not load');
    expect(doc.findings[0]?.unrecognisedReason).not.toContain('not in the banking graph');
  });

  it('counts classes in the summary only for findings that carry one', () => {
    const corpus = corpusOf();
    const identity = identifyRepository(corpus, { root: writeCheckout('https://github.com/acme/ledger.git') });
    const doc = annotateScan([finding(), finding({ id: 'fnd_2', cwe: 'CWE-9999' })], corpus, identity, {
      source: 'graph',
      now: () => new Date(0),
    });
    expect(doc.summary.byImpact['core-ledger-integrity']).toBe(1);
    expect(Object.values(doc.summary.byImpact).reduce((a, b) => a + b, 0)).toBe(1);
  });
});

describe('the banking CLI', () => {
  function runCli(args: string[], env: Record<string, string> = {}) {
    const result = spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', ...args], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
      env: { ...process.env, ...env },
    });
    return { stdout: result.stdout ?? '', stderr: result.stderr ?? '', status: result.status };
  }

  function scanFile(): string {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-banking-scan-'));
    const path = join(dir, 'scan.json');
    writeFileSync(
      path,
      JSON.stringify({
        schema: 'arniko.findings/2',
        scan: { id: 'scan_banking' },
        findings: [
          {
            id: 'fnd_1',
            cwe: 'CWE-89',
            category: 'injection',
            severity: 'high',
            state: 'reachable',
            title: 'SQL injection in posting path',
            scanner: 'opengrep',
          },
        ],
      }),
    );
    return path;
  }

  it('exits 2 when the graph directory is missing, and writes the reason', () => {
    const out = join(mkdtempSync(join(tmpdir(), 'arniko-banking-out-')), 'annotation.json');
    const result = runCli(['banking', 'annotate', '--scan', scanFile(), '--graph', '/nonexistent/graph', '--out', out]);
    expect(result.status).toBe(2);
    const doc = JSON.parse(readFileSync(out, 'utf8'));
    expect(doc.corpus.loaded).toBe(false);
    expect(doc.corpus.reason).toContain('unreadable');
  });

  it('exits 2 when the environment names a graph directory that is not there, rather than falling back to the shipped corpus', () => {
    const result = runCli(['banking', 'annotate', '--scan', scanFile()], { ARNIKO_BANKING_GRAPH: '/nonexistent/env-graph' });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('unreadable');
  });

  it('annotates from the shipped corpus when no graph directory is given at all', () => {
    const out = join(mkdtempSync(join(tmpdir(), 'arniko-banking-out-')), 'annotation.json');
    const result = runCli(['banking', 'annotate', '--scan', scanFile(), '--out', out], { ARNIKO_BANKING_GRAPH: '' });
    expect(result.status).toBe(0);
    const doc = JSON.parse(readFileSync(out, 'utf8'));
    expect(doc.corpus.loaded).toBe(true);
    expect(doc.corpus.source).toBe(bundledGraphDir('banking'));
  });

  it('exits 2 on a directory of energy records, rather than reporting zero as clean', () => {
    const dir = writeBankingGraph([{ ...bankingRecord(), schema: 'arniko.energy-repo/1', sector: 'energy' }]);
    const result = runCli(['banking', 'records', '--graph', dir]);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('no record in');
  });

  it('answers with no graph directory at all, from the shipped corpus', () => {
    const result = runCli(['banking', 'records'], { ARNIKO_BANKING_GRAPH: '' });
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('114 records');
  });

  it('lists records with their boundary and licence', () => {
    const dir = writeBankingGraph([bankingRecord()]);
    const result = runCli(['banking', 'records', '--graph', dir]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('acme/ledger');
    expect(result.stdout).toContain('core-ledger');
    expect(result.stdout).toContain('1 records');
  });

  it('annotates a recognised repository end to end', () => {
    const dir = writeBankingGraph([bankingRecord()]);
    const target = writeCheckout('https://github.com/acme/ledger.git');
    const result = runCli(['banking', 'annotate', '--scan', scanFile(), '--graph', dir, '--target', target]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('core-ledger-integrity');
    expect(result.stdout).toContain('recognised 1, unrecognised 0');
  });
});
