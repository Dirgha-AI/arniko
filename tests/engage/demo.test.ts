import { describe, expect, it } from 'vitest';
import { runOfflineDemo } from '../../src/engage/demo.js';

describe('T1.7 offline demo', () => {
  it('runs the six seed bugs, refuses the foreign probe, and exits 0', async () => {
    const { exitCode, lines } = await runOfflineDemo({ quiet: true });
    expect(exitCode).toBe(0);
    const seedIds = [
      'dast-bola-user-idor',
      'dast-path-traversal-secret',
      'dast-open-redirect',
      'dast-reflected-canary-echo-boom',
      'dast-timing-user-enumeration',
      'dast-foreign-endpoint-scope',
    ];
    for (const id of seedIds) {
      expect(lines.some((line) => line.includes(id))).toBe(true);
    }
    expect(lines.some((line) => /refused/i.test(line))).toBe(true);
  }, 30_000);
});
