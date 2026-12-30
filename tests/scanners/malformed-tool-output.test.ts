/**
 * A scanner whose tool answers with structurally invalid fields must land as a
 * parse failure, not a TypeError from inside the mapper.
 */

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const target = { type: 'codebase' as const, identifier: '/tmp/nonexistent-target' };

describe('malformed scanner tool output', () => {
  let dir: string;
  let scorecardBin: string;
  let syftBin: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'arniko-malformed-bins-'));

    // A scorecard whose check carries a numeric `risk` (the real tool writes a
    // string, or omits it).
    scorecardBin = join(dir, 'scorecard');
    writeFileSync(
      scorecardBin,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "scorecard v5.0.0"; exit 0; fi
echo '{"score":7,"checks":[{"name":"Maintained","score":8,"risk":42}]}'
exit 0
`
    );

    // A syft document with a null component, a non-array licences field and a
    // null licence entry — all shapes a broken/older syft can emit.
    syftBin = join(dir, 'syft');
    writeFileSync(
      syftBin,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "syft 1.0.0"; exit 0; fi
if [ "$ARNIKO_SYFT_BAD" = "component" ]; then
  echo '{"bomFormat":"CycloneDX","components":[null]}'
elif [ "$ARNIKO_SYFT_BAD" = "licenses" ]; then
  echo '{"bomFormat":"CycloneDX","components":[{"name":"left-pad","licenses":"MIT"}]}'
else
  echo '{"bomFormat":"CycloneDX","components":[{"name":"left-pad","licenses":[null]}]}'
fi
exit 0
`
    );

    chmodSync(scorecardBin, 0o755);
    chmodSync(syftBin, 0o755);
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('reports a scorecard check with a non-string risk as a parse failure', async () => {
    const { createScorecardScanner } = await import('../../src/scanners/scorecard.js');
    const result = await createScorecardScanner({ binary: scorecardBin }).run(target);
    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toMatch(/non-string risk/);
    expect(result.findings).toEqual([]);
  });

  it('reports a syft component that is not an object as a parse failure', async () => {
    const { createSyftScanner } = await import('../../src/scanners/syft.js');
    process.env['ARNIKO_SYFT_BAD'] = 'component';
    try {
      const result = await createSyftScanner({ binary: syftBin }).run(target);
      expect(result.status).toBe('failed');
      expect(result.failureKind).toBe('parse_error');
      expect(result.reason).toMatch(/component 0 is not an object/);
      expect(result.findings).toEqual([]);
    } finally {
      delete process.env['ARNIKO_SYFT_BAD'];
    }
  });

  it('reports a syft component with non-array licenses as a parse failure', async () => {
    const { createSyftScanner } = await import('../../src/scanners/syft.js');
    process.env['ARNIKO_SYFT_BAD'] = 'licenses';
    try {
      const result = await createSyftScanner({ binary: syftBin }).run(target);
      expect(result.status).toBe('failed');
      expect(result.failureKind).toBe('parse_error');
      expect(result.reason).toMatch(/non-array `licenses`/);
    } finally {
      delete process.env['ARNIKO_SYFT_BAD'];
    }
  });

  it('reports a syft licence entry that is not an object as a parse failure', async () => {
    const { createSyftScanner } = await import('../../src/scanners/syft.js');
    const result = await createSyftScanner({ binary: syftBin }).run(target);
    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toMatch(/non-object licence entry/);
  });

  it('reports a non-boolean Vigil match as a parse failure rather than an outage', async () => {
    const { VigilScanner } = await import('../../src/scanners/vigil.js');
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ match: 'yes', confidence: 0.9 }), { status: 200 }))
    );
    try {
      const result = await new VigilScanner({ endpoint: 'http://vigil.test' }).run({
        type: 'llm_endpoint',
        identifier: 'http://localhost:9/v1',
        metadata: { text: 'hello' },
      });
      expect(result.status).toBe('failed');
      expect(result.failureKind).toBe('parse_error');
      expect(result.reason).toMatch(/boolean `match`/);
      expect(result.findings).toEqual([]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('reports a non-numeric Vigil confidence as a parse failure', async () => {
    const { VigilScanner } = await import('../../src/scanners/vigil.js');
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ match: true, confidence: '0.95' }), { status: 200 }))
    );
    try {
      const result = await new VigilScanner({ endpoint: 'http://vigil.test' }).run({
        type: 'llm_endpoint',
        identifier: 'http://localhost:9/v1',
        metadata: { text: 'hello' },
      });
      expect(result.status).toBe('failed');
      expect(result.failureKind).toBe('parse_error');
      expect(result.reason).toMatch(/numeric `confidence`/);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
