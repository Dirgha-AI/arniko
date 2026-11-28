/**
 * An unavailable tool must land as `skipped` with a reason, never as a
 * completed scan with no findings.
 *
 * The scan path treats those two outcomes differently: a skipped scanner tells a
 * caller the target was not examined, while a completed scanner with zero
 * findings says it was examined and is clean. These tests pin that down for the
 * adapters whose tool is a local daemon or an account-backed CLI, using an
 * endpoint that refuses connections and a PATH with no scanner on it, so they
 * hold on a machine where those tools happen to be installed.
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

/** Port 9 (discard) is closed here and refuses connections immediately. */
const deadEndpoint = 'http://127.0.0.1:9';

describe('an unreachable tool is a skip, not a clean scan', () => {
  it('reports vigil as skipped when its server refuses connections', async () => {
    const { VigilScanner } = await import('../../src/scanners/vigil.js');
    const result = await new VigilScanner({ endpoint: deadEndpoint }).run({
      type: 'llm_endpoint',
      identifier: 'http://localhost:8080',
    });

    expect(result.status).toBe('skipped');
    expect(result.findings).toEqual([]);
    expect(result.reason).toContain('Vigil server unreachable');
    expect(result.reason).toContain(deadEndpoint);
  });

  it('reports falco as skipped when its events API refuses connections', async () => {
    const { FalcoScanner } = await import('../../src/scanners/falco.js');
    const result = await new FalcoScanner({ endpoint: deadEndpoint }).run({
      type: 'container',
      identifier: 'arniko:test',
    });

    expect(result.status).toBe('skipped');
    expect(result.findings).toEqual([]);
    expect(result.reason).toContain('Falco events API unreachable');
  });
});

describe('snyk without its CLI and without a key', () => {
  const originalPath = process.env['PATH'];

  beforeEach(() => {
    // An empty directory on PATH: `snyk version` cannot resolve, whatever the
    // machine has installed.
    process.env['PATH'] = mkdtempSync(join(tmpdir(), 'arniko-empty-path-'));
  });

  afterEach(() => {
    process.env['PATH'] = originalPath;
  });

  it('reports a dependency scan as skipped rather than throwing', async () => {
    const { SnykScanner } = await import('../../src/scanners/snyk.js');
    const result = await new SnykScanner({}).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan-deps',
    });

    expect(result.status).toBe('skipped');
    expect(result.findings).toEqual([]);
    expect(result.reason).toContain('snyk CLI not found');
    expect(result.reason).toContain('no API key configured');
  });

  it('reports a container scan as skipped rather than throwing', async () => {
    const { SnykScanner } = await import('../../src/scanners/snyk.js');
    const result = await new SnykScanner({ apiKey: 'unused-in-this-path' }).run({
      type: 'container',
      identifier: 'arniko:test',
    });

    expect(result.status).toBe('skipped');
    expect(result.reason).toContain('container and IaC scans require it');
  });
});
