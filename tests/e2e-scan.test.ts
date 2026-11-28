/**
 * End-to-end scan against the real fixture tree, using whatever scanner
 * binaries exist on the machine. Each case skips (loudly, by name) when its
 * binary is unavailable, so CI without the tools still runs the rest of the
 * suite; `tests/scanners/parsers.test.ts` covers the parsing offline.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'child_process';
import { cpSync, mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import type { ArnikoConfig } from '../src/orchestrator.js';
import type { ScanResult } from '../src/orchestrator.js';

const hasBinary = (name: string): boolean => {
  try {
    execFileSync('which', [name], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
};

const AVAILABLE = {
  opengrep: hasBinary('opengrep'),
  trivy: hasBinary('trivy'),
  betterleaks: hasBinary('betterleaks'),
  bandit: hasBinary('bandit'),
  trufflehog: hasBinary('trufflehog'),
};
const anyBinary = Object.values(AVAILABLE).some(Boolean);
// The AWS-key case is anchored on `app/config.ts:2`, the line the planted key
// sits on. Opengrep reports it there; betterleaks' own rule matches the same
// file one line later at `:3` as a generic API key, so gating this case on
// betterleaks would fail on a machine that has betterleaks and not opengrep.
// Betterleaks' reading of this tree is asserted exactly by its captured-fixture
// parser test; this case is here to prove a real binary reaches a real finding
// through the whole orchestrator.
const awsKeyScanner = AVAILABLE.opengrep;

const CONFIG: ArnikoConfig = {
  concurrency: 2,
  scanners: {
    // No `rules`: the opengrep adapter's default is the first-party pack that
    // ships in this package, so this case also proves a default install detects
    // the committed key without fetching a registry set it may not ship.
    opengrep: { enabled: true },
    trivy: { enabled: true, config: { scanners: ['misconfig', 'secret'] } },
    betterleaks: { enabled: true },
    bandit: { enabled: true },
    trufflehog: { enabled: true, config: { results: 'verified,unverified,unknown,filtered_unverified' } },
  },
};

async function scan(target: string): Promise<ScanResult> {
  const orchestrator = new ArnikoOrchestrator(CONFIG);
  const scanId = await orchestrator.startScan('e2e-user', 'repository', target, Object.keys(CONFIG.scanners));
  for (let i = 0; i < 600; i++) {
    const details = await orchestrator.getScanDetails(scanId);
    if (details && (details.status === 'completed' || details.status === 'failed')) return details;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('scan did not finish within 60s');
}

describe.skipIf(!anyBinary)('end-to-end scan', () => {
  beforeAll(() => {
    const missing = Object.entries(AVAILABLE)
      .filter(([, present]) => !present)
      .map(([name]) => name);
    if (missing.length > 0) {
      console.warn(`[e2e] scanner binaries missing, those scanners will be skipped: ${missing.join(', ')}`);
    }
  });

  it.skipIf(!awsKeyScanner)('reports the hardcoded AWS key in the fixture tree as a finding', async () => {
    // Copied out of `tests/` because opengrep's default .opengrepignore skips
    // paths named tests/, which would make this case pass vacuously.
    const dir = mkdtempSync(join(tmpdir(), 'arniko-vuln-'));
    cpSync(new URL('./fixtures/scan/', import.meta.url), dir, { recursive: true });

    const details = await scan(dir);

    expect(details.status).toBe('completed');
    expect(details.findings.length).toBeGreaterThan(0);

    const aws = details.findings.find(
      (f) => f.file?.endsWith('app/config.ts') && f.line === 2
    );
    expect(aws, `no finding at app/config.ts:2 in\n${JSON.stringify(details.scanners)}`).toBeDefined();
    expect(aws?.severity).toBe('high');
    expect(['betterleaks', 'opengrep']).toContain(aws?.tool);

    // Nothing fabricated can reach the findings stream.
    expect(details.findings.some((f) => f.metadata?.['simulated'] === true)).toBe(false);
    expect(details.findings.some((f) => f.ruleId === 'arniko.simulation')).toBe(false);
  }, 90_000);

  it('reports no findings on a clean directory and names the scanners that were skipped', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-clean-'));
    writeFileSync(join(dir, 'hello.ts'), "export const greet = (name: string): string => `hello ${name}`;\n");

    const details = await scan(dir);

    expect(details.findings).toEqual([]);

    const completed = details.scanners.filter((s) => s.status === 'completed');
    expect(completed.length).toBeGreaterThan(0);

    for (const report of details.scanners) {
      if (report.status !== 'completed') {
        expect(report.reason, `${report.tool} was ${report.status} without a reason`).toBeTruthy();
      }
    }
  }, 90_000);
});
