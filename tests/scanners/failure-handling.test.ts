/**
 * A scanner that crashes or is killed must land as a failed result, never as a
 * clean one, and a malformed output must never escape into the event loop.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { chmodSync, mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const target = { type: 'llm_endpoint' as const, identifier: 'http://localhost:9/v1' };

describe('malformed and interrupted scanner output', () => {
  let dir: string;
  let deepteamBin: string;
  let betterleaksBin: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'arniko-fake-bins-'));

    // A DeepTeam that "succeeds" with structurally invalid JSON.
    deepteamBin = join(dir, 'deepteam');
    writeFileSync(
      deepteamBin,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "deepteam 1.0.0"; exit 0; fi
echo '{"results":[null]}'
exit 0
`
    );

    // A betterleaks that dies from SIGTERM before writing a report.
    betterleaksBin = join(dir, 'betterleaks');
    writeFileSync(
      betterleaksBin,
      `#!/bin/sh
if [ "$1" = "version" ]; then echo "1.10.1"; exit 0; fi
kill -TERM $$
`
    );

    chmodSync(deepteamBin, 0o755);
    chmodSync(betterleaksBin, 0o755);
  });

  afterAll(() => {
    expect(dir).toBeTruthy();
  });

  it('rejects structurally malformed DeepTeam payloads instead of reading them as clean', async () => {
    const { DeepTeamScanner } = await import('../../src/scanners/deepteam.js');
    const scanner = new DeepTeamScanner({});

    expect(() => scanner.parseOutput('{"results":[null]}')).toThrow(/results-shaped entries/);
    expect(() => scanner.parseOutput('{"results":[{"vulnerability":"x"},null]}')).toThrow(
      /results-shaped entries/
    );
    expect(() => scanner.parseOutput('{"results":{}}')).toThrow(/no results/);
    // A bare empty array is progress output, not a results document.
    expect(() => scanner.parseOutput('[]')).toThrow(/no results document/);
    // Exit-0 output with no JSON document at all is a failed scan, not a clean
    // one: a banner or progress text must not read as "no vulnerabilities".
    expect(() => scanner.parseOutput('starting deep team scan…')).toThrow(/no results document/);
    // A bare array of progress objects is not a results document.
    expect(() => scanner.parseOutput('[{"progress":1}]')).toThrow(/results/);
    expect(() => scanner.parseOutput('[{}]')).toThrow(/results/);
    expect(() => scanner.parseOutput('')).toThrow(/no output/);
  });

  it('finds results behind a JSON progress line and in a pretty-printed document', async () => {
    const { DeepTeamScanner } = await import('../../src/scanners/deepteam.js');
    const scanner = new DeepTeamScanner({});

    const withProgress = '{"status":"running"}\n{"results":[{"attack_type":"jailbreak","severity":"HIGH","score":0.9}]}';
    expect(scanner.parseOutput(withProgress)).toHaveLength(1);

    // A top-level array is accepted when its entries are results-shaped.
    expect(
      scanner.parseOutput('[{"attack_type":"jailbreak","vulnerability":"role play","severity":"HIGH","score":0.9}]')
    ).toHaveLength(1);

    const pretty = JSON.stringify(
      { results: [{ attack_type: 'jailbreak', severity: 'HIGH', score: 0.9 }] },
      null,
      2
    );
    expect(scanner.parseOutput(pretty)).toHaveLength(1);

    // A banner followed by a pretty-printed document: no single line parses,
    // and the run still has to yield its findings.
    expect(scanner.parseOutput(`DeepTeam v1.0.0 — red teaming\n${pretty}`)).toHaveLength(1);

    // A trailing JSON array from progress output must not mask the results.
    expect(
      scanner.parseOutput('{"results":[{"attack_type":"jailbreak","severity":"HIGH","score":0.9}]}\n[]')
    ).toHaveLength(1);

    // A pretty-printed document whose line for a one-element array is a bare
    // scalar (here the value inside "tags").
    const withScalar = JSON.stringify(
      { results: [{ attack_type: 'jailbreak', severity: 'HIGH', score: 0.9, tags: ['a'] }] },
      null,
      2
    );
    expect(withScalar).toContain('\n        "a"');
    expect(scanner.parseOutput(`DeepTeam v1.0.0\n${withScalar}`)).toHaveLength(1);
  });

  it('reports a DeepTeam run with malformed output as failed, not clean', async () => {
    const { DeepTeamScanner } = await import('../../src/scanners/deepteam.js');
    const scanner = new DeepTeamScanner({ binary: deepteamBin });

    const result = await scanner.run(target);
    expect(result.status).toBe('failed');
    // The wrapper names it a report that does not parse; deepteam's own parser
    // is what decided the document was not one.
    expect(result.error ?? result.reason).toMatch(/does not parse/);
    expect(result.failureKind).toBe('parse_error');
    expect(result.findings).toEqual([]);
  });

  it('reports a signal-terminated betterleaks scan as failed, not clean', async () => {
    const { BetterLeaksScanner } = await import('../../src/scanners/betterleaks.js');
    const scanner = new BetterLeaksScanner({ binary: betterleaksBin });

    const result = await scanner.run({ type: 'codebase', identifier: dir });
    expect(result.status).toBe('failed');
    // The wrapper names the signal and classifies the stop; a signal never reads
    // as a completed scan.
    expect(result.error ?? result.reason).toContain('killed by SIGTERM');
    expect(result.failureKind).toBe('crash');
    expect(result.findings).toEqual([]);
  });
});
