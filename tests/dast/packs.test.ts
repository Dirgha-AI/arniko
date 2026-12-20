/**
 * The DAST attack packs and the loader that refuses the undecidable ones.
 *
 * Two claims are tested here.
 *
 * 1. The shipped packs load. Both carry probes whose oracles sit inside the
 *    closed `OracleKind` list, and all three fixtures on disk: vulnerable,
 *    hardened, absence. A pack that lost its hardened twin on disk would
 *    otherwise look exactly like a pack that has one.
 * 2. Bad packs are refused by named reason. A probe with no oracle is
 *    `pack-without-oracle`; an oracle outside the closed list is
 *    `unknown-oracle-kind`; an undeclared or absent hardened twin is
 *    `missing-fixture` naming the kind. The names matter: they are what a
 *    pack author reads, and `pack-without-oracle` is the same refusal the
 *    oracle contract already names.
 *
 * `schema.json` is held to the same pack in both directions: the shipped
 * packs validate against it, and a pack edited to drop or invent an oracle
 * does not. The schema enum and `ORACLE_KINDS` are asserted equal, so the
 * JSON contract cannot drift from the code that enforces it.
 */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Ajv2020, type AnySchema } from 'ajv/dist/2020.js';
import { parse } from 'yaml';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DAST_FIXTURE_KINDS,
  DastPackError,
  ORACLE_KINDS,
  dastPackDirectory,
  loadDastPack,
  loadDastPacks,
  validateDastPack,
} from '../../src/dast/index.js';

const temporary: string[] = [];

afterEach(() => {
  for (const directory of temporary.splice(0)) rmSync(directory, { recursive: true, force: true });
});

const FIXTURE_BODY = '# fixture\nx = 1\n';

function tempPack(packYaml: string, fixtureKinds: readonly string[] = [...DAST_FIXTURE_KINDS]): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-dast-pack-'));
  temporary.push(directory);
  writeFileSync(join(directory, 'pack.yaml'), packYaml);
  for (const kind of fixtureKinds) {
    const dir = join(directory, 'fixtures', kind);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'app.py'), FIXTURE_BODY);
  }
  return directory;
}

/** The refusal a load raises, or a test failure when the pack loaded anyway. */
function refusalOf(run: () => unknown): DastPackError {
  try {
    run();
  } catch (error) {
    if (error instanceof DastPackError) return error;
    throw error;
  }
  throw new Error('expected the pack to be refused, but it loaded');
}

const VALID_PACK = `
id: arniko-dast-test-pack
version: "1.0.0"
class: test-class
name: A test pack
cwe: CWE-601
probes:
  - id: probe-one
    oracle: differential
    request:
      method: GET
      path: /target?value=external
    comparison:
      method: GET
      path: /target?value=local
fixtures:
  vulnerable: fixtures/vulnerable
  hardened: fixtures/hardened
  absence: fixtures/absence
`;

describe('the shipped packs', () => {
  const { packs } = loadDastPacks(dastPackDirectory());
  const byId = new Map(packs.map((pack) => [pack.id, pack]));

  it('load, one per directory, each with its class, CWE and probes', () => {
    expect([...byId.keys()].sort()).toEqual(['arniko-dast-bfla', 'arniko-dast-bola', 'arniko-dast-open-redirect', 'arniko-dast-path-traversal', 'arniko-dast-reflected-xss']);
    for (const pack of packs) {
      expect(pack.cwe, pack.id).toMatch(/^CWE-\d+$/);
      expect(pack.version, pack.id).toMatch(/^\d+\.\d+\.\d+$/);
      expect(pack.probes.length, pack.id).toBeGreaterThan(0);
      for (const probe of pack.probes) {
        expect(probe.class, `${pack.id}/${probe.id}`).toBe(pack.class);
        expect(ORACLE_KINDS, `${pack.id}/${probe.id}`).toContain(probe.oracle);
      }
    }
  });

  it('carry all three fixtures on disk, each holding a non-empty file', () => {
    for (const pack of packs) {
      for (const kind of DAST_FIXTURE_KINDS) {
        const fixture = pack.fixtures[kind];
        expect(fixture.files.length, `${pack.id}/${kind}`).toBeGreaterThan(0);
        for (const file of fixture.files) {
          expect(readFileSync(file, 'utf8').trim(), file).not.toBe('');
        }
      }
    }
  });
});

describe('loading a pack from disk', () => {
  it('accepts a valid pack and fills the probe class in from the pack', () => {
    const pack = loadDastPack(tempPack(VALID_PACK));
    expect(pack.id).toBe('arniko-dast-test-pack');
    expect(pack.probes).toHaveLength(1);
    expect(pack.probes[0]?.class).toBe('test-class');
    expect(pack.probes[0]?.oracle).toBe('differential');
    expect(pack.fixtures.hardened.files).toHaveLength(1);
  });

  it('rejects a pack whose probe declares no oracle', () => {
    const withoutOracle = VALID_PACK.replace('    oracle: differential\n', '');
    const error = refusalOf(() => loadDastPack(tempPack(withoutOracle)));
    expect(error.issues.map((issue) => issue.code)).toContain('pack-without-oracle');
    expect(error.message).toContain('pack-without-oracle');
    expect(error.message).toContain('probe-one');
  });

  it('rejects a pack that declares no probes at all, also as pack-without-oracle', () => {
    const noProbes = `
id: arniko-dast-test-pack
version: "1.0.0"
class: test-class
cwe: CWE-601
probes: []
fixtures:
  vulnerable: fixtures/vulnerable
  hardened: fixtures/hardened
  absence: fixtures/absence
`;
    const error = refusalOf(() => loadDastPack(tempPack(noProbes)));
    expect(error.issues.map((issue) => issue.code)).toContain('pack-without-oracle');
  });

  it('rejects an oracle outside the closed OracleKind list, naming the allowed list', () => {
    const modelOracle = VALID_PACK.replace('oracle: differential', 'oracle: model-judgement');
    const error = refusalOf(() => loadDastPack(tempPack(modelOracle)));
    expect(error.issues.map((issue) => issue.code)).toContain('unknown-oracle-kind');
    expect(error.message).toContain('model-judgement');
    expect(error.message).toContain('differential');
    expect(error.message).toContain('canary');
  });

  it('rejects a pack missing its hardened twin in the declaration', () => {
    const noHardened = VALID_PACK.replace('  hardened: fixtures/hardened\n', '');
    const error = refusalOf(() => loadDastPack(tempPack(noHardened, ['vulnerable', 'absence'])));
    const missing = error.issues.filter((issue) => issue.code === 'missing-fixture');
    expect(missing.map((issue) => issue.fixture)).toContain('hardened');
    expect(error.message).toContain('hardened twin');
  });

  it('rejects a pack whose declared hardened directory is absent on disk', () => {
    const error = refusalOf(() => loadDastPack(tempPack(VALID_PACK, ['vulnerable', 'absence'])));
    const missing = error.issues.filter((issue) => issue.code === 'missing-fixture');
    expect(missing.map((issue) => issue.fixture)).toEqual(['hardened']);
  });
});

describe('validateDastPack, without the filesystem', () => {
  const validDocument = () => ({
    id: 'arniko-dast-test-pack',
    version: '1.0.0',
    class: 'test-class',
    cwe: 'CWE-601',
    probes: [
      {
        id: 'probe-one',
        oracle: 'canary',
        request: { method: 'GET', path: '/documents?name=..%2Fcanary.txt' },
      },
    ],
    fixtures: {
      vulnerable: 'fixtures/vulnerable',
      hardened: 'fixtures/hardened',
      absence: 'fixtures/absence',
    },
  });

  it('accepts a valid document and narrows its oracles to OracleKind', () => {
    const result = validateDastPack(validDocument());
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.pack.probes[0]?.oracle).toBe('canary');
  });

  it('names every missing fixture kind when none are declared', () => {
    const document = validDocument() as Record<string, unknown>;
    delete document['fixtures'];
    const result = validateDastPack(document);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      const missing = result.issues.filter((issue) => issue.code === 'missing-fixture');
      expect(missing.map((issue) => issue.fixture)).toEqual(['vulnerable', 'hardened', 'absence']);
    }
  });

  it('refuses a timing probe with no threshold', () => {
    const document = validDocument();
    const first = document.probes[0];
    if (!first) throw new Error('the valid document has no probe to edit');
    document.probes[0] = { ...first, oracle: 'timing' };
    const result = validateDastPack(document);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.issues.map((issue) => issue.code)).toContain('invalid-pack');
  });

  it('refuses two probes sharing an id', () => {
    const document = validDocument();
    document.probes.push({ ...document.probes[0] } as (typeof document.probes)[number]);
    const result = validateDastPack(document);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.issues.map((issue) => issue.code)).toContain('duplicate-probe-id');
  });
});

describe('schema.json', () => {
  const schemaText = readFileSync(join(dastPackDirectory(), 'schema.json'), 'utf8');
  const schema = JSON.parse(schemaText) as AnySchema;
  const ajv = new Ajv2020({ allErrors: true, strict: true, allowUnionTypes: true });
  const validate = ajv.compile(schema);

  it('carries the same closed oracle list as ORACLE_KINDS', () => {
    const parsed = JSON.parse(schemaText) as {
      properties: { probes: { items: { properties: { oracle: { enum: string[] } } } } };
    };
    expect(parsed.properties.probes.items.properties.oracle.enum).toEqual([...ORACLE_KINDS]);
  });

  it('validates both shipped packs as written', () => {
    for (const directory of ['open-redirect', 'path-traversal', 'reflected-xss']) {
      const document = parse(readFileSync(join(dastPackDirectory(), directory, 'pack.yaml'), 'utf8')) as unknown;
      expect(validate(document), directory).toBe(true);
    }
  });

  it('rejects a probe whose oracle is invented, and one whose oracle is omitted', () => {
    const invented = parse(readFileSync(join(dastPackDirectory(), 'open-redirect', 'pack.yaml'), 'utf8')) as {
      probes: Array<Record<string, unknown>>;
    };
    invented.probes[0] = { ...invented.probes[0], oracle: 'llm-signoff' };
    expect(validate(invented)).toBe(false);

    const omitted = parse(readFileSync(join(dastPackDirectory(), 'open-redirect', 'pack.yaml'), 'utf8')) as {
      probes: Array<Record<string, unknown>>;
    };
    delete omitted.probes[0]?.['oracle'];
    expect(validate(omitted)).toBe(false);
  });
});
