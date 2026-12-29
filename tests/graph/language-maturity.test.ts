/**
 * Language maturity model (SEM-LANG-046).
 *
 * A maturity record is a declared, tested capability set: lifecycle kind,
 * capability flags, limits and the conformance corpus that proves it. The
 * tests hold every record to the identity registry and to the filesystem, and
 * pin the explicit unknown: a language with no record is `undeclared` with a
 * reason, never an implied capability.
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { IDENTITY_BOUNDARY, LANGUAGE_IDENTITIES, languageIdentity } from '../../src/graph/language-identity.js';
import {
  LANGUAGE_MATURITY,
  UNDECLARED_REASON,
  languageReport,
  languageReportEntry,
  languageStatus,
  languageStatuses,
} from '../../src/graph/language-maturity.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

const CAPABILITY_FLAGS = [
  'parse',
  'functions',
  'classes',
  'calls',
  'imports',
  'entries',
  'sinks',
  'sources',
  'taint',
  'crossFile',
];

function runCli(args: string[]) {
  return spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', 'graph', 'languages', ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });
}

describe('the declared maturity records', () => {
  it('name an identity, its lifecycle and every capability flag', () => {
    for (const [id, maturity] of Object.entries(LANGUAGE_MATURITY)) {
      const identity = languageIdentity(id);
      expect(identity, `maturity record ${id} has no identity`).not.toBeNull();
      expect(maturity.id).toBe(id);
      expect(maturity.state).toBe('declared');
      expect(maturity.lifecycle).toBe(identity?.reader);
      expect(Object.keys(maturity.capabilities).sort()).toEqual([...CAPABILITY_FLAGS].sort());
      expect(maturity.capabilities.parse, `${id} declares capabilities without a parser`).toBe(true);
      expect(maturity.limits.length, `${id} declares no limit`).toBeGreaterThan(0);
      expect(maturity.conformance.length, `${id} names no conformance corpus`).toBeGreaterThan(0);
    }
  });

  it('point at conformance corpora that exist in this tree', () => {
    for (const [id, maturity] of Object.entries(LANGUAGE_MATURITY)) {
      for (const corpus of maturity.conformance) {
        expect(fs.existsSync(path.join(repoRoot, corpus)), `${id} names ${corpus}, which does not exist`).toBe(true);
      }
    }
  });

  it('never let a data format claim executable capabilities', () => {
    const json = LANGUAGE_MATURITY['json'];
    expect(json?.lifecycle).toBe('data');
    expect(json?.capabilities.parse).toBe(true);
    expect(json?.capabilities.functions).toBe(false);
    expect(json?.capabilities.classes).toBe(false);
    expect(json?.capabilities.calls).toBe(false);
    expect(json?.capabilities.entries).toBe(false);
    expect(json?.capabilities.sinks).toBe(false);
    expect(json?.capabilities.taint).toBe(false);
  });
});

describe('undeclared languages are an explicit unknown', () => {
  it('reports no record and a reason instead of a capability claim', () => {
    for (const status of languageStatuses()) {
      if (LANGUAGE_MATURITY[status.identity.id]) {
        expect(status.maturity, status.identity.id).not.toBeNull();
        expect(status.undeclaredReason, status.identity.id).toBeNull();
      } else {
        expect(status.maturity, status.identity.id).toBeNull();
        expect(status.undeclaredReason, status.identity.id).toBe(UNDECLARED_REASON);
      }
    }
    expect(languageStatus('cobol')).toBeNull();
  });
});

describe('the language report', () => {
  it('is versioned, deterministic and carries the identity boundary', () => {
    const report = languageReport();
    expect(report.version).toBe(1);
    expect(report.boundary).toBe(IDENTITY_BOUNDARY);
    expect(report.languages.map((language) => language.id)).toEqual(LANGUAGE_IDENTITIES.map((identity) => identity.id));
    expect(languageReport()).toEqual(report);
  });

  it('projects a declared record with its capabilities, limits and corpus', () => {
    const entry = languageReportEntry('json');
    expect(entry?.maturity).toBe('declared');
    expect(entry?.capabilities?.parse).toBe(true);
    expect(entry?.limits?.length).toBeGreaterThan(0);
    expect(entry?.conformance).toContain('tests/graph/parse/json.test.ts');
    expect(entry?.undeclaredReason).toBeNull();
    expect(languageReportEntry('cobol')).toBeNull();
  });

  it('prints the report as JSON from the real CLI', () => {
    const result = runCli(['--json']);
    expect(result.status).toBe(0);
    const report = JSON.parse(result.stdout) as ReturnType<typeof languageReport>;
    expect(report).toEqual(languageReport());
  }, 60_000);

  it('prints one language by name and refuses an unknown name with exit 2', () => {
    const found = runCli(['solidity', '--json']);
    expect(found.status).toBe(0);
    expect(JSON.parse(found.stdout)).toEqual(languageReportEntry('solidity'));

    const unknown = runCli(['cobol']);
    expect(unknown.status).toBe(2);
    expect(unknown.stderr).toContain("unknown language 'cobol'");
    expect(unknown.stderr).toContain('Known languages:');
  }, 60_000);
});
