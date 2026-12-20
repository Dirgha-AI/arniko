/**
 * The BOLA and BFLA authorization packs.
 *
 * Two claims are tested here.
 *
 * 1. Both packs load through `src/dast/load.ts`: id, class, CWE, the
 *    differential oracle with `expectedDifference: content`, the declared
 *    candidate and comparison requests with their actor headers, and all
 *    three non-empty fixtures on disk.
 * 2. A copy of either pack with its oracle removed is refused under the named
 *    reason `pack-without-oracle`, never loaded and never defaulted.
 */

import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { dastPackDirectory, loadDastPack } from '../../src/dast/load.js';
import { DastPackError } from '../../src/dast/validate.js';

const temporary: string[] = [];

afterEach(() => {
  for (const directory of temporary.splice(0)) rmSync(directory, { recursive: true, force: true });
});

const PACKS = [
  {
    directory: 'bola',
    id: 'arniko-dast-bola',
    class: 'bola',
    method: 'GET',
    candidatePath: '/api/users/u2',
    comparisonPath: '/api/users/u1',
    candidateActor: 'u1',
    comparisonActor: 'u1',
  },
  {
    directory: 'bfla',
    id: 'arniko-dast-bfla',
    class: 'bfla',
    method: 'POST',
    candidatePath: '/api/admin/users',
    comparisonPath: '/api/admin/users',
    candidateActor: 'u1',
    comparisonActor: 'admin',
  },
] as const;

describe.each(PACKS)('rules/dast/$directory pack', (expected) => {
  const packDirectory = join(dastPackDirectory(), expected.directory);
  const pack = loadDastPack(packDirectory);

  it('loads through load.ts with a content differential probe and three non-empty fixtures', () => {
    expect(pack.id).toBe(expected.id);
    expect(pack.class).toBe(expected.class);
    expect(pack.cwe).toMatch(/^CWE-\d+$/);
    expect(pack.probes.length).toBeGreaterThan(0);
    expect(pack.fixtures.vulnerable.files.length).toBeGreaterThan(0);
    expect(pack.fixtures.hardened.files.length).toBeGreaterThan(0);
    expect(pack.fixtures.absence.files.length).toBeGreaterThan(0);
    for (const probe of pack.probes) {
      expect(probe.class).toBe(expected.class);
      expect(probe.oracle).toBe('differential');
      expect(probe.expectedDifference).toBe('content');
      expect(probe.request.method).toBe(expected.method);
      expect(probe.request.path).toBe(expected.candidatePath);
      expect(probe.request.headers).toEqual({ 'X-User': expected.candidateActor });
      expect(probe.comparison).toBeDefined();
      expect(probe.comparison?.method).toBe(expected.method);
      expect(probe.comparison?.path).toBe(expected.comparisonPath);
      expect(probe.comparison?.headers).toEqual({ 'X-User': expected.comparisonActor });
    }
  });

  it('rejects a copy with the oracle removed under pack-without-oracle', () => {
    const directory = mkdtempSync(join(tmpdir(), `arniko-dast-${expected.directory}-`));
    temporary.push(directory);
    cpSync(packDirectory, directory, { recursive: true });
    const packFile = join(directory, 'pack.yaml');
    const original = readFileSync(packFile, 'utf8');
    const withoutOracle = original.replace('    oracle: differential\n', '');
    expect(withoutOracle, 'oracle line must be present to remove').not.toBe(original);
    writeFileSync(packFile, withoutOracle);

    let caught: unknown;
    try {
      loadDastPack(directory);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(DastPackError);
    const error = caught as DastPackError;
    expect(error.issues.map((issue) => issue.code)).toContain('pack-without-oracle');
    expect(error.message).toContain('pack-without-oracle');
  });
});
