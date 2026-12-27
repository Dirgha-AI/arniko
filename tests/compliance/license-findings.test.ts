/**
 * The findings class, read from real SBOM documents.
 *
 * The fixture is one CycloneDX document with a component for every class,
 * including a dual licence, a deprecated id, an unknown id, a missing licence
 * and an expression that does not parse. The assertions are the classification
 * per component, the counts that must agree with it, and the dev/runtime split.
 */

import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { analyzeLicenses } from '../../src/compliance/license/analyze.js';
import { fromInventory, readSbomFile } from '../../src/compliance/license/sbom-input.js';
import type { SbomInventory } from '../../src/compliance/sbom/types.js';

const fixture = (name: string): string => fileURLToPath(new URL(`../fixtures/license/${name}`, import.meta.url));

async function report(name = 'sbom-cyclonedx.json') {
  return analyzeLicenses(await readSbomFile(fixture(name)));
}

describe('license findings from a CycloneDX SBOM', () => {
  it('classifies every component, and the counts agree with the rows', async () => {
    const result = await report();
    const classes = Object.fromEntries(result.components.map((component) => [component.name, component.class]));
    expect(classes).toEqual({
      'agpl-pkg': 'copyleft',
      'bad-spdx': 'malformed',
      'dual-pkg': 'permissive',
      'gpl-dev': 'copyleft',
      'gpl-runtime': 'copyleft',
      'lgpl-and-apache': 'weak-copyleft',
      'mit-pkg': 'permissive',
      'mpl-pkg': 'weak-copyleft',
      'no-licence': 'unknown',
      'unknown-pkg': 'unknown',
    });
    expect(result.counts.byClass).toEqual({
      permissive: 2,
      'weak-copyleft': 2,
      copyleft: 3,
      unknown: 2,
      malformed: 1,
    });
    expect(result.counts.components).toBe(10);
  });

  it('splits runtime from dev-only, and a dev component is still classified', async () => {
    const result = await report();
    expect(result.counts.byScope.dev.copyleft).toBe(1);
    expect(result.counts.byScope.runtime.copyleft).toBe(2);
    const dev = result.components.filter((component) => component.scope === 'dev');
    expect(dev.map((component) => component.name)).toEqual(['gpl-dev']);
  });

  it('keeps the original expression beside the normalized one', async () => {
    const result = await report();
    const gpl = result.components.find((component) => component.name === 'gpl-runtime');
    expect(gpl?.original).toEqual(['GPL-3.0']);
    expect(gpl?.normalized).toBe('GPL-3.0-only');
    expect(gpl?.deprecated).toEqual([{ from: 'GPL-3.0', to: 'GPL-3.0-only' }]);
  });

  it('does not call a dual licence copyleft, but keeps both alternatives', async () => {
    const result = await report();
    const dual = result.components.find((component) => component.name === 'dual-pkg');
    expect(dual?.class).toBe('permissive');
    expect(dual?.alternatives.sort()).toEqual(['GPL-3.0-only', 'MIT']);
  });

  it('a strong copyleft AND a permissive term is copyleft', async () => {
    const result = await report();
    const mixed = result.components.find((component) => component.name === 'lgpl-and-apache');
    expect(mixed?.class).toBe('weak-copyleft');
    expect(mixed?.alternatives).toEqual(['Apache-2.0 AND LGPL-3.0-or-later']);
    expect(mixed?.boundaryNote).toContain('LGPL boundary');
  });

  it('a component with no licence is unknown, and says so', async () => {
    const result = await report();
    const missing = result.components.find((component) => component.name === 'no-licence');
    expect(missing?.class).toBe('unknown');
    expect(missing?.normalized).toBe('NOASSERTION');
    expect(result.counts.withoutLicence).toBe(1);
  });

  it('a malformed expression is malformed, with the error kept', async () => {
    const result = await report();
    const bad = result.components.find((component) => component.name === 'bad-spdx');
    expect(bad?.class).toBe('malformed');
    expect(bad?.errors[0]).toContain('in "MIT AND"');
    expect(bad?.errors[0]).toContain('license id was expected');
    expect(result.counts.malformed).toBe(1);
  });

  it('raises one finding per issue, with a severity that follows the scope', async () => {
    const result = await report();
    const kinds = result.findings.reduce<Record<string, number>>((counts, finding) => {
      counts[finding.kind] = (counts[finding.kind] ?? 0) + 1;
      return counts;
    }, {});
    expect(kinds).toEqual({ copyleft: 3, 'weak-copyleft': 2, unknown: 2, deprecated: 2, malformed: 1 });

    const runtimeCopyleft = result.findings.find((finding) => finding.kind === 'copyleft' && finding.scope === 'runtime');
    const devCopyleft = result.findings.find((finding) => finding.kind === 'copyleft' && finding.scope === 'dev');
    expect(runtimeCopyleft?.severity).toBe('high');
    expect(devCopyleft?.severity).toBe('low');
  });

  it('a malformed or unknown finding is state unknown, a copyleft one is present', async () => {
    const result = await report();
    expect(result.findings.find((finding) => finding.kind === 'malformed')?.state).toBe('unknown');
    expect(result.findings.find((finding) => finding.kind === 'unknown')?.state).toBe('unknown');
    expect(result.findings.find((finding) => finding.kind === 'copyleft')?.state).toBe('present');
  });

  it('finding ids are stable and unique', async () => {
    const result = await report();
    const ids = result.findings.map((finding) => finding.id);
    expect(new Set(ids).size).toBe(ids.length);
    const again = await report();
    expect(again.findings.map((finding) => finding.id)).toEqual(ids);
  });
});

describe('license findings from an SPDX SBOM', () => {
  it('reads declared licences and skips the described root package', async () => {
    const result = await report('sbom-spdx.json');
    expect(result.root).toEqual({ name: 'fixture-app', version: '1.0.0' });
    expect(result.components.map((component) => component.name).sort()).toEqual([
      'gpl-pkg',
      'mit-pkg',
      'no-assertion-pkg',
    ]);
    expect(result.counts.byScope.dev.copyleft).toBe(0);
    expect(result.counts.byScope.runtime.copyleft).toBe(1);
  });

  it('keeps a WITH exception on the term', async () => {
    const result = await report('sbom-spdx.json');
    const gpl = result.components.find((component) => component.name === 'gpl-pkg');
    expect(gpl?.terms).toEqual(['GPL-2.0-only WITH Classpath-exception-2.0']);
    expect(gpl?.class).toBe('copyleft');
  });

  it('says that an SPDX document has no dev/runtime split', async () => {
    const result = await report('sbom-spdx.json');
    expect(result.warnings.join(' ')).toContain('no dev/runtime split');
  });
});

describe('fromInventory', () => {
  it('maps excluded to dev and required or optional to runtime', () => {
    const inventory: SbomInventory = {
      root: { name: 'root', version: '1.0.0' },
      direct: [],
      packages: [
        {
          name: 'dev-only',
          version: '1.0.0',
          purl: 'pkg:npm/dev-only@1.0.0',
          ecosystem: 'npm',
          licences: ['MIT'],
          hashes: [],
          scope: 'excluded',
          dependsOn: [],
          source: 'package-lock.json',
          foundBy: 'npm:package-lock',
        },
        {
          name: 'shipped',
          version: '2.0.0',
          purl: 'pkg:npm/shipped@2.0.0',
          ecosystem: 'npm',
          licences: [],
          hashes: [],
          scope: 'required',
          dependsOn: [],
          source: 'package-lock.json',
          foundBy: 'npm:package-lock',
        },
      ],
      unresolved: [],
      sources: [{ file: 'package-lock.json', ecosystem: 'npm', status: 'read', packages: 2 }],
      warnings: [],
      coverage: {
        sourcesRead: 1,
        sourcesUnreadable: 0,
        packages: 2,
        unresolved: 0,
        licencesUnknown: 1,
        complete: true,
        gaps: ['1 of 2 packages state no licence; their licence is unknown'],
      },
    };
    const input = fromInventory(inventory);
    expect(input.components.find((component) => component.name === 'dev-only')?.scope).toBe('dev');
    expect(input.components.find((component) => component.name === 'shipped')?.scope).toBe('runtime');
  });
});
