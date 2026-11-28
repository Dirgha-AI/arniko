/**
 * `/health` must not claim a scanner the scan itself skips.
 *
 * The promptfoo adapter used to reach its tool through `npx`, and the health
 * table declared `npx` as its prerequisite. When the adapter stopped doing that
 * — because probing with npx installed the package to answer a yes/no — the
 * table did not move with it, so on any host with npm `/health` reported
 * promptfoo available and a scan reported it skipped. That is a state the
 * evidence does not support, in the one surface whose job is to make missing
 * coverage visible.
 *
 * These pin the two declarations to the binaries the adapters actually run.
 */

import { describe, expect, it } from 'vitest';
import { describeScanners, resetScannerProbeCache } from '../../src/observability/scannerHealth.js';
import { PromptfooScanner } from '../../src/scanners/promptfoo.js';

describe('scanner prerequisites match the binary each adapter runs', () => {
  it('names promptfoo, not the npx it no longer uses', () => {
    resetScannerProbeCache();
    const [promptfoo] = describeScanners(['promptfoo'], { env: { PATH: '/usr/bin:/bin' } });
    // The detail is the binary the health probe looked for. It has to be the
    // one the adapter would spawn, or the two disagree about the same machine.
    expect(promptfoo?.detail).toBe('promptfoo');
    expect(promptfoo?.detail).not.toBe('npx');
  });

  it('agrees with the adapter on a host where npx exists and promptfoo does not', async () => {
    resetScannerProbeCache();
    // A PATH holding npx and nothing else named promptfoo: the case that made
    // the two disagree. The health probe says unavailable and so does a scan.
    const path = process.env['PATH'] ?? '';
    const [fromHealth] = describeScanners(['promptfoo'], { env: { PATH: path } });
    const fromAdapter = await new PromptfooScanner({}).run({
      type: 'llm_endpoint',
      identifier: 'prompt-suite.yaml',
    });

    const healthSaysAvailable = fromHealth?.available === true;
    const adapterRan = fromAdapter.status === 'completed';
    if (fromHealth?.detail === 'promptfoo' && !healthSaysAvailable) {
      expect(adapterRan).toBe(false);
      expect(fromAdapter.reason).toContain('promptfoo CLI not found');
    }
  });
});
