/**
 * CycloneDX VEX out: the same six states, in the shape `consume.ts` already reads.
 *
 * Two things are checked here beyond the mapping. The document is deterministic
 * (two calls with one `now` are byte-identical), and it round-trips: Arniko
 * reads its own CycloneDX document back and applies its `not_affected`
 * statements as VEX exclusions.
 *
 * No CycloneDX JSON schema is vendored under `schema/`, so the structural
 * assertions below (the fields `consume.ts` reads) are the always-run check.
 * The dev dependency `@cyclonedx/cyclonedx-library` does ship the 1.6 schema;
 * when it is installed the emitted document is validated against it too, and
 * that case is skipped rather than faked when it is not.
 */

import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { flagsFor, valuesFor } from '../src/cli/completion.js';
import { applySuppressions } from '../src/contract/suppress.js';
import { EmptyVexError, isVexFormat } from '../src/vex/emit.js';
import { readVexDocument } from '../src/vex/consume.js';
import { serializeCycloneDxVex, vexToCycloneDx } from '../src/vex/cyclonedx.js';
import { documentForState } from './contract/fixtures.js';
import { NOW } from './output/fixtures.js';

const PRODUCT = { purl: 'pkg:npm/%40dirgha/arniko@0.2.0' };

const STATE_CASES = [
  ['exploitable', 'exploitable'],
  ['reachable', 'exploitable'],
  ['present', 'exploitable'],
  ['unknown', 'in_triage'],
  ['unreachable', 'not_affected'],
  ['not_applicable', 'not_affected'],
] as const;

describe('the six states, as a CycloneDX reader sees them', () => {
  for (const [state, expected] of STATE_CASES) {
    it(`maps ${state} to analysis.state ${expected}`, async () => {
      const vex = vexToCycloneDx(await documentForState(state), { product: PRODUCT, now: NOW });
      expect(vex.vulnerabilities[0]?.analysis.state).toBe(expected);
    });
  }

  it('gives unreachable the justification that permits not_affected', async () => {
    const vex = vexToCycloneDx(await documentForState('unreachable'), { product: PRODUCT, now: NOW });
    const analysis = vex.vulnerabilities[0]?.analysis;
    expect(analysis?.justification).toBe('code_not_reachable');
    expect(analysis?.detail).toContain('completed and excluded every route');
  });

  it('names the excluding rule for an excluded finding', async () => {
    const vex = vexToCycloneDx(await documentForState('not_applicable'), { product: PRODUCT, now: NOW });
    expect(vex.vulnerabilities[0]?.analysis.detail).toContain('policy:exclude-test-fixtures');
  });

  it('says in_triage for unknown, and that it is not a denial', async () => {
    const vex = vexToCycloneDx(await documentForState('unknown'), { product: PRODUCT, now: NOW });
    const analysis = vex.vulnerabilities[0]?.analysis;
    expect(analysis?.state).toBe('in_triage');
    expect(analysis?.detail).toContain('Not analysed:');
    expect(analysis?.detail).toContain('absence of an answer, not a denial');
  });

  it('carries the remediation into the detail', async () => {
    const vex = vexToCycloneDx(await documentForState('present'), { product: PRODUCT, now: NOW });
    expect(vex.vulnerabilities[0]?.analysis.detail).toContain('Remediation: Parameterise the query.');
  });

  it('publishes the exclusion an accepted finding carries, rather than a bare exploitable', async () => {
    const withBaseline = applySuppressions(await documentForState('reachable'), {
      baseline: {
        baseline: {
          schema: 'arniko.baseline/1',
          target: null,
          createdAt: NOW.toISOString(),
          entries: [
            {
              id: null,
              scanner: 'opengrep',
              rule: 'python.lang.security.audit.sqli',
              file: 'src/db.ts',
              line: 12,
              title: 'SQL injection',
              reason: 'accepted while the route is rewritten',
              acceptedBy: 'salik',
              acceptedAt: '2026-11-20T00:00:00.000Z',
              expires: '2027-01-01T00:00:00.000Z',
            },
          ],
        },
        path: 'accepted.json',
      },
      now: NOW,
    });
    const detail = vexToCycloneDx(withBaseline, { product: PRODUCT, now: NOW }).vulnerabilities[0]?.analysis.detail ?? '';
    expect(detail).toContain('accepted.json');
    expect(detail).toContain('accepted while the route is rewritten');
    expect(detail).toContain('expires 2027-01-01');
  });
});

describe('the document identity', () => {
  it('names the product, the engine and the time it was written', async () => {
    const vex = vexToCycloneDx(await documentForState('present'), {
      product: { purl: 'pkg:npm/x@1.0.0' },
      now: NOW,
    });
    expect(vex.bomFormat).toBe('CycloneDX');
    expect(vex.specVersion).toBe('1.6');
    expect(vex.version).toBe(1);
    expect(vex.metadata.timestamp).toBe(NOW.toISOString());
    expect(vex.metadata.tools.components[0]).toMatchObject({ name: 'arniko', version: '0.2.0' });
    // The affects entry and the component ref agree, so a reader that resolves
    // refs through components gets the product PURL back rather than a dangling id.
    expect(vex.components[0]).toMatchObject({ 'bom-ref': 'pkg:npm/x@1.0.0', purl: 'pkg:npm/x@1.0.0' });
    expect(vex.vulnerabilities[0]?.affects).toEqual([{ ref: 'pkg:npm/x@1.0.0' }]);
  });

  it('is byte-identical for the same scan and the same now', async () => {
    const document = await documentForState('present');
    const first = serializeCycloneDxVex(vexToCycloneDx(document, { product: PRODUCT, now: NOW }));
    const second = serializeCycloneDxVex(vexToCycloneDx(document, { product: PRODUCT, now: NOW }));
    expect(second).toBe(first);
  });

  it('derives the serial from the scan id, not from the clock', async () => {
    const document = await documentForState('present');
    const earlier = vexToCycloneDx(document, { product: PRODUCT, now: new Date('2026-01-01T00:00:00.000Z') });
    const later = vexToCycloneDx(document, { product: PRODUCT, now: NOW });
    expect(later.serialNumber).toBe(earlier.serialNumber);
    // A version-5-shaped UUID: version nibble 5, RFC 4122 variant.
    expect(later.serialNumber).toMatch(
      /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(later.metadata.timestamp).not.toBe(earlier.metadata.timestamp);
  });

  it('refuses to write a document with no vulnerabilities', async () => {
    const empty = { ...(await documentForState('present')), findings: [] };
    expect(() => vexToCycloneDx(empty as never, { product: PRODUCT, now: NOW })).toThrow(EmptyVexError);
  });
});

describe('the round trip through the reader Arniko itself consumes', () => {
  it('reads the emitted document back as not_affected with code_not_reachable', async () => {
    const text = serializeCycloneDxVex(
      vexToCycloneDx(await documentForState('unreachable'), { product: PRODUCT, now: NOW }),
    );
    const reading = readVexDocument(text, 'ours.cdx.json');
    expect(reading.format).toBe('cyclonedx');
    expect(reading.issues).toEqual([]);
    expect(reading.statements[0]?.status).toBe('not_affected');
    expect(reading.statements[0]?.justification).toBe('code_not_reachable');
    expect(reading.statements[0]?.products).toEqual([PRODUCT.purl]);
  });

  it('applies the emitted not_affected statement as a VEX exclusion', async () => {
    const reading = readVexDocument(
      serializeCycloneDxVex(vexToCycloneDx(await documentForState('unreachable'), { product: PRODUCT, now: NOW })),
      'ours.cdx.json',
    );
    const applied = applySuppressions(await documentForState('present'), {
      vex: [{ path: 'ours.cdx.json', reading }],
      product: PRODUCT.purl,
      now: NOW,
    });
    expect(applied.findings[0]?.state).toBe('not_applicable');
    expect(applied.findings[0]?.suppression?.kind).toBe('vex');
  });
});

describe('the CycloneDX 1.6 schema, when the dev dependency ships it', () => {
  const require = createRequire(import.meta.url);
  type Validator = ((value: unknown) => boolean) & { errors?: unknown[] | null };
  type Compiler = new (options?: object) => {
    compile: (schema: object) => Validator;
    addSchema: (schema: object) => unknown;
  };
  const Ajv = require('ajv') as Compiler;
  const addFormats = require('ajv-formats') as (ajv: unknown) => unknown;
  const addFormatsDraft2019 = require('ajv-formats-draft2019') as (ajv: unknown) => unknown;
  const schemaDir = fileURLToPath(
    new URL('../node_modules/@cyclonedx/cyclonedx-library/res/schema/', import.meta.url),
  );
  const bomPath = join(schemaDir, 'bom-1.6.SNAPSHOT.schema.json');

  it('validates the emitted document', async (context) => {
    if (!existsSync(bomPath)) {
      context.skip();
      return;
    }
    const ajv = new Ajv({ strict: false, allErrors: true });
    addFormats(ajv);
    // The schema uses `iri-reference` and `idn-email`, which ajv-formats does
    // not know; the draft-2019 plugin registers them.
    addFormatsDraft2019(ajv);
    ajv.addSchema(JSON.parse(readFileSync(join(schemaDir, 'jsf-0.82.SNAPSHOT.schema.json'), 'utf8')));
    ajv.addSchema(JSON.parse(readFileSync(join(schemaDir, 'spdx.SNAPSHOT.schema.json'), 'utf8')));
    // The schema file refers to its siblings by their SNAPSHOT file names; the
    // shipped copies carry the stable $ids, so the refs are rewritten to match
    // what was registered above rather than renaming the files on disk.
    const bom = JSON.parse(
      readFileSync(bomPath, 'utf8')
        .replaceAll('jsf-0.82.SNAPSHOT.schema.json', 'jsf-0.82.schema.json')
        .replaceAll('spdx.SNAPSHOT.schema.json', 'spdx.schema.json'),
    );
    const validate = ajv.compile(bom);
    const vex = vexToCycloneDx(await documentForState('not_applicable'), { product: PRODUCT, now: NOW });
    expect(validate(vex), JSON.stringify(validate.errors?.slice(0, 5))).toBe(true);
  });
});

describe('the CLI flag and its completion', () => {
  it('offers --vex-format and its two values', () => {
    expect(flagsFor('scan')).toContain('--vex-format');
    expect(valuesFor('--vex-format', { scanners: [], formats: [] })).toEqual(['openvex', 'cyclonedx']);
  });

  it('accepts exactly the formats the flag documents, and refuses the rest', () => {
    // The CLI parses --vex-format through this predicate, so an unknown name is
    // a usage error rather than a silent OpenVEX fallback.
    expect(isVexFormat('openvex')).toBe(true);
    expect(isVexFormat('cyclonedx')).toBe(true);
    expect(isVexFormat('spdx')).toBe(false);
    expect(isVexFormat('')).toBe(false);
    expect(isVexFormat(undefined)).toBe(false);
  });
});
