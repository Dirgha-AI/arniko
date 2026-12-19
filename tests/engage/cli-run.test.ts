import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { handleEngageCommand } from '../../src/engage/cli.js';
import { signMandate, type UnsignedMandate } from '../../src/scope/mandate.js';
import type { Mandate } from '../../src/scope/types.js';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const CANARY = `arniko-cny-0123abcd-${'f'.repeat(32)}`;

function captureConsole(): string[] {
  const out: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(' '));
  });
  vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(' '));
  });
  return out;
}

function mandateFor(port: number, overrides: Partial<UnsignedMandate> = {}): Mandate {
  const now = Date.now();
  const unsigned: UnsignedMandate = {
    version: 1,
    id: 'cli-run-mandate',
    authorisedBy: { name: 'Test Signer', keyId: 'cli-test-key' },
    issuedAt: new Date(now).toISOString(),
    notBefore: new Date(now - 60_000).toISOString(),
    notAfter: new Date(now + 3_600_000).toISOString(),
    selectors: [{ kind: 'host', value: '127.0.0.1' }],
    methods: ['POST'],
    paths: [],
    ports: [port],
    allowInsecure: true,
    blastRadius: 'read-only',
    rateLimitPerMinute: 100,
    ...overrides,
  };
  return signMandate(unsigned, privateKey);
}

function planFor(port: number, mandate: Mandate) {
  return {
    version: 1,
    id: 'plan-cli-test',
    mandate,
    steps: [
      {
        id: 'step-echo',
        class: 'reflected-xss',
        probe: {
          id: 'probe-echo',
          class: 'reflected-xss',
          oracle: 'canary',
          request: {
            method: 'POST',
            path: `http://127.0.0.1:${port}/echo`,
            headers: { 'content-type': 'text/plain' },
            body: CANARY,
          },
        },
      },
    ],
  };
}

interface Loopback {
  readonly port: number;
  readonly requests: string[];
  close(): Promise<void>;
}

async function startLoopback(): Promise<Loopback> {
  const requests: string[] = [];
  const server = http.createServer((req, res) => {
    requests.push(`${req.method ?? ''} ${req.url ?? ''}`);
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(body);
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('loopback server has no port');
  return {
    port: address.port,
    requests,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

let dir: string;
let pubkeyPath: string;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-engage-cli-run-'));
  pubkeyPath = path.join(dir, 'pubkey.pem');
  fs.writeFileSync(pubkeyPath, publicKey.export({ type: 'spki', format: 'pem' }) as string, 'utf8');
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('arniko engage run', () => {
  it('missing --plan exits 1', async () => {
    const out = captureConsole();
    const code = await handleEngageCommand(['run']);
    expect(code).toBe(1);
    expect(out.join('\n')).toMatch(/--plan is required/);
  });

  it('unreadable plan exits 1', async () => {
    const out = captureConsole();
    const missing = path.join(dir, 'does-not-exist.json');
    const code = await handleEngageCommand(['run', '--plan', missing]);
    expect(code).toBe(1);
    expect(out.join('\n')).toMatch(/could not read plan/i);
  });

  it('unverifiable mandate exits 1 and sends nothing', async () => {
    const loopback = await startLoopback();
    try {
      const planPath = path.join(dir, 'plan.json');
      const storeDir = path.join(dir, 'store');
      const mandate = mandateFor(loopback.port);
      fs.writeFileSync(planPath, JSON.stringify(planFor(loopback.port, mandate)), 'utf8');

      // No key supplied: the mandate cannot be verified.
      let out = captureConsole();
      expect(await handleEngageCommand(['run', '--plan', planPath, '--store', storeDir])).toBe(1);
      expect(out.join('\n')).toMatch(/mandate cannot be verified/i);

      // Tampered mandate with the trusted key: still refused.
      vi.restoreAllMocks();
      const tampered: Mandate = {
        ...mandate,
        selectors: [{ kind: 'host', value: '127.0.0.2' }],
      };
      fs.writeFileSync(planPath, JSON.stringify(planFor(loopback.port, tampered)), 'utf8');
      out = captureConsole();
      expect(
        await handleEngageCommand([
          'run',
          '--plan',
          planPath,
          '--store',
          storeDir,
          '--pubkey',
          pubkeyPath,
        ]),
      ).toBe(1);
      expect(out.join('\n')).toMatch(/mandate cannot be verified/i);
      expect(loopback.requests).toHaveLength(0);
    } finally {
      await loopback.close();
    }
  });

  it('runs a 1-step plan against the loopback server and prints the receipt hash', async () => {
    const loopback = await startLoopback();
    try {
      const planPath = path.join(dir, 'plan.json');
      const storeDir = path.join(dir, 'store');
      fs.writeFileSync(
        planPath,
        JSON.stringify(planFor(loopback.port, mandateFor(loopback.port))),
        'utf8',
      );
      const out = captureConsole();
      const code = await handleEngageCommand([
        'run',
        '--plan',
        planPath,
        '--store',
        storeDir,
        '--pubkey',
        pubkeyPath,
      ]);
      const text = out.join('\n');
      expect(code).toBe(0);
      expect(text).toContain('step-echo');
      expect(text).toContain('state=complete');
      expect(text).toMatch(/receipt head [0-9a-f]{64}/);
      expect(loopback.requests.length).toBeGreaterThan(0);
    } finally {
      await loopback.close();
    }
  });
});
