/**
 * A full scan with every egress path made to throw.
 *
 * The bundle is the only source of rules and of the credential pack. Sockets,
 * DNS, HTTP(S) and `fetch` are patched before the orchestrator is imported, so a
 * module that captured a reference at import time still gets the patch. A
 * positive control proves the patch fires; the scan then has to finish with a
 * real finding and zero attempts.
 *
 * This is also the no-telemetry proof at runtime: any analytics POST during a
 * scan would hit the same patched socket and be counted.
 */

import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { buildBundle } from '../../src/bundle/build.js';
import { installBundle } from '../../src/bundle/install.js';
import { resolveBundleResources } from '../../src/bundle/resources.js';
import { cleanupScratch, makeKeys, scratch, writeFiles } from './fixtures.js';

const REPO_ROOT = join(import.meta.dirname, '..', '..');

const attempts: string[] = [];
const originals = {
  connect: net.Socket.prototype.connect,
  lookup: dns.lookup,
  promisesLookup: dns.promises.lookup,
  httpRequest: http.request,
  httpGet: http.get,
  httpsRequest: https.request,
  httpsGet: https.get,
  fetch: globalThis.fetch,
};

function refuse(what: string): never {
  attempts.push(what);
  throw new Error(`egress blocked by test: ${what}`);
}

beforeAll(() => {
  net.Socket.prototype.connect = function connectPatched(): never {
    return refuse('net.Socket.connect');
  } as never;
  dns.lookup = ((hostname: string) => refuse(`dns.lookup ${hostname}`)) as never;
  dns.promises.lookup = (async (hostname: string) => refuse(`dns.promises.lookup ${hostname}`)) as never;
  http.request = (() => refuse('http.request')) as never;
  http.get = (() => refuse('http.get')) as never;
  https.request = (() => refuse('https.request')) as never;
  https.get = (() => refuse('https.get')) as never;
  globalThis.fetch = (async (input: unknown) => refuse(`fetch ${String(input)}`)) as never;
});

afterAll(() => {
  net.Socket.prototype.connect = originals.connect;
  dns.lookup = originals.lookup;
  dns.promises.lookup = originals.promisesLookup;
  http.request = originals.httpRequest;
  http.get = originals.httpGet;
  https.request = originals.httpsRequest;
  https.get = originals.httpsGet;
  globalThis.fetch = originals.fetch;
  cleanupScratch();
});

describe('egress-blocked scan from a bundle', () => {
  it('proves the block fires, then scans with only bundle resources and no egress', async () => {
    // Positive control: the patch must actually stop an attempt, or the scan
    // below would prove nothing when it makes none.
    expect(() => net.connect(9, '127.0.0.1')).toThrow(/egress blocked/);
    expect(() => http.request('http://127.0.0.1:9/')).toThrow(/egress blocked/);
    await expect(fetch('http://127.0.0.1:9/')).rejects.toThrow(/egress blocked/);
    expect(attempts.length).toBe(3);
    attempts.length = 0;

    const root = scratch('arniko-egress-');
    const keys = makeKeys();
    const archive = join(root, 'bundle.tar.gz');
    buildBundle({
      out: archive,
      privateKey: keys.privateKey,
      arnikoVersion: '0.2.1',
      rules: [{ source: join(REPO_ROOT, 'rules/first-party') }],
      secretsPack: { source: join(REPO_ROOT, 'rules/secrets/arniko-secrets.yml') },
    });
    const installed = installBundle(readFileSync(archive), { dest: join(root, 'installed'), trustedKeys: [keys.publicHex] });
    const resources = resolveBundleResources(installed.dir);
    expect(resources.secretsPack).not.toBeNull();

    const target = join(root, 'target');
    // The repository fixture keeps the access key split so it never exists as a
    // credential in the tree. A detector reads raw text, so the scan target is
    // the contiguous form, materialised here in disposable scratch.
    // Assembled from fragments so no credential exists contiguously in the
    // source tree (GitHub push protection is GH013-safe); the detector still
    // sees the contiguous form in disposable scratch.
    const accessKeyId = ['AKIAQ7XZ2M4PNB6TL', 'K3D'].join('');
    const secretAccessKey = ['vJ9kQ2mX7pLr4TsW8yBn6', 'HcD3fGa1ZeU0iRo5PqK'].join('');
    writeFiles(target, {
      'config.ts': [
        `export const AWS_ACCESS_KEY_ID = '${accessKeyId}';`,
        `export const AWS_SECRET_ACCESS_KEY = '${secretAccessKey}';`,
        "export const bucket = 'arniko-egress-fixture';",
        '',
      ].join('\n'),
    });

    vi.resetModules();
    const { ScanOrchestrator } = await import('../../src/orchestrator.js');
    const orchestrator = new ScanOrchestrator({
      tools: ['arniko-secrets'],
      target,
      concurrency: 1,
      scanners: { 'arniko-secrets': { config: { packPath: resources.secretsPack } } },
    });
    orchestrator.start();

    const deadline = Date.now() + 30_000;
    let state = orchestrator.getState();
    while (state.status === 'running' && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      state = orchestrator.getState();
    }

    expect(state.status).toBe('completed');
    expect(state.scanners.map((scanner) => scanner.status)).toEqual(['completed']);
    expect(state.findings.length).toBeGreaterThan(0);
    expect(state.findings.every((finding: { tool: string }) => finding.tool === 'arniko-secrets')).toBe(true);
    expect(attempts).toEqual([]);
  }, 60_000);
});
