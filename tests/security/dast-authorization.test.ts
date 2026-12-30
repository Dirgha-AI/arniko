import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('dns/promises', () => ({
  resolveTxt: vi.fn(),
  lookup: vi.fn(),
}));

import { lookup, resolveTxt } from 'dns/promises';
import { DASTAuthorization } from '../../src/security/dast-authorization.js';

const mockedResolveTxt = vi.mocked(resolveTxt);
const mockedLookup = vi.mocked(lookup);

beforeEach(() => {
  mockedResolveTxt.mockRejectedValue(new Error('no txt'));
  mockedLookup.mockResolvedValue([{ address: '93.184.216.34', family: 4 }] as never);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('DAST ownership verification', () => {
  it('does not fetch localhost or private addresses', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const auth = new DASTAuthorization();
    expect(await auth.verifyOwnership('127.0.0.1', 'token')).toBe(false);
    expect(await auth.verifyOwnership('localhost', 'token')).toBe(false);
    expect(await auth.verifyOwnership('169.254.169.254', 'token')).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('matches the TXT record exactly after joining chunks', async () => {
    mockedResolveTxt.mockResolvedValue([['arniko-ver', 'ify=abc123']]);
    const auth = new DASTAuthorization();
    expect(await auth.verifyOwnership('example.com', 'abc123')).toBe(true);
  });

  it('rejects token prefixes and empty tokens', async () => {
    const fetchMock = vi.fn(async () => new Response('nothing here', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    mockedResolveTxt.mockResolvedValue([['arniko-verify=abc123extra']]);
    const auth = new DASTAuthorization();
    expect(await auth.verifyOwnership('example.com', 'abc123')).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    fetchMock.mockClear();
    expect(await auth.verifyOwnership('example.com', '')).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('ignores a malformed authorized-targets file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-dast-'));
    try {
      const file = join(dir, 'authorized-targets.json');
      writeFileSync(file, JSON.stringify({ not: 'an array' }));
      const auth = new DASTAuthorization();
      (auth as unknown as { configPath: string }).configPath = file;
      expect(auth.getAuthorizedTargets()).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
