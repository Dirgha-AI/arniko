import { describe, it, expect } from 'vitest';
import { validateScanTarget } from '../../src/scanners/target-policy.js';

const base = {};

describe('api/llm target policy', () => {
  it('leaves repo and container targets alone', () => {
    expect(validateScanTarget('repo', '../src', base)).toEqual({ ok: true });
    expect(validateScanTarget('container', 'alpine:3.19', base)).toEqual({ ok: true });
  });

  it('accepts a public https endpoint', () => {
    expect(validateScanTarget('llm', 'https://api.example.com/v1', base)).toEqual({ ok: true });
    expect(validateScanTarget('api', 'https://api.example.com/v1', base)).toEqual({ ok: true });
  });

  it('refuses metadata, loopback, private, and non-http schemes', () => {
    for (const target of [
      'http://169.254.169.254/latest/meta-data/',
      'https://127.0.0.1/',
      'https://10.0.0.5/',
      'https://192.168.1.1/',
      'https://[::1]/',
      'file:///etc/passwd',
      'ftp://example.com/',
    ]) {
      expect(validateScanTarget('llm', target, base).ok, target).toBe(false);
    }
  });

  it('requires an absolute URL', () => {
    expect(validateScanTarget('llm', 'api.example.com', base).ok).toBe(false);
  });

  it('refuses userinfo before any adapter runs', () => {
    expect(validateScanTarget('llm', 'https://user:pass@api.example.com/', base).ok).toBe(false);
  });

  it('allows loopback only with an explicit local opt-in', () => {
    expect(validateScanTarget('llm', 'http://localhost:8000/v1', base).ok).toBe(false);
    expect(
      validateScanTarget('llm', 'http://localhost:8000/v1', { ARNIKO_ALLOW_LOCAL_LLM: '1' }).ok,
    ).toBe(true);
  });

  it('enforces ARNIKO_ALLOWED_LLM_HOSTS when set', () => {
    const env = { ARNIKO_ALLOWED_LLM_HOSTS: 'api.example.com,*.trusted.example' };
    expect(validateScanTarget('llm', 'https://api.example.com/v1', env).ok).toBe(true);
    expect(validateScanTarget('llm', 'https://sub.trusted.example/v1', env).ok).toBe(true);
    expect(validateScanTarget('llm', 'https://other.example/v1', env).ok).toBe(false);
  });
});
