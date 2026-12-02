import { describe, it, expect } from 'vitest';
import { scannerEnv } from '../../src/scanners/env.js';

describe('scanner environment allowlist', () => {
  it('keeps the runtime path and drops unrelated credentials', () => {
    const env = scannerEnv([], {
      PATH: '/usr/bin',
      HOME: '/home/scanner',
      ARNIKO_CANARY_SECRET: 'do-not-leak',
      ARNIKO_DATABASE_URL: 'postgres://secret',
      AWS_SECRET_ACCESS_KEY: 'secret',
      GITHUB_TOKEN: 'secret',
    });

    expect(env.PATH).toBe('/usr/bin');
    expect(env.HOME).toBe('/home/scanner');
    expect(env.ARNIKO_CANARY_SECRET).toBeUndefined();
    expect(env.ARNIKO_DATABASE_URL).toBeUndefined();
    expect(env.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(env.GITHUB_TOKEN).toBeUndefined();
  });

  it('passes only a tool-specific variable the adapter names', () => {
    const env = scannerEnv(['TRIVY_CACHE_DIR'], {
      PATH: '/usr/bin',
      TRIVY_CACHE_DIR: '/var/cache/trivy',
      TRIVY_PASSWORD: 'secret',
    });

    expect(env.TRIVY_CACHE_DIR).toBe('/var/cache/trivy');
    expect(env.TRIVY_PASSWORD).toBeUndefined();
  });
});
