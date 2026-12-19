/**
 * The DAST fixture app: a deliberately vulnerable local target (seeded bugs,
 * published answer key in seed.json) and its fixed twin.
 *
 * Boots both servers as child processes on ephemeral loopback ports — main
 * port 0, foreign port 0 on the vulnerable server (the OS assigns; the
 * servers print `DAST_APP_LISTENING main=<port> foreign=<port>` so the test
 * learns the assigned ports) — drives the seeded requests from seed.json
 * verbatim, and asserts the answer key: four bugs proved on the vulnerable
 * server and not-proved on the fixed one, two deliberately inconclusive.
 *
 * No Docker, and no host is contacted other than 127.0.0.1: the open-redirect
 * probe uses `redirect: 'manual'` and inspects the Location header, so the
 * off-host target is never fetched.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { createServer as createNetServer } from 'node:net';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const FIXTURE_DIR = fileURLToPath(new URL('../test/fixtures/dast-app/', import.meta.url));
const ORACLE_KINDS = new Set(['differential', 'timing', 'out-of-band', 'canary', 'state-diff']);
const ORACLE_REASONS = new Set([
  'baseline-missing',
  'no-discriminating-difference',
  'callback-not-received',
  'timing-below-threshold',
  'second-identity-unavailable',
  'request-blocked-by-scope',
  'step-errored',
  'step-timed-out',
  'pack-without-oracle',
]);
const EXPECTED_IDS = [
  'dast-bola-user-idor',
  'dast-path-traversal-secret',
  'dast-open-redirect',
  'dast-reflected-canary-echo-boom',
  'dast-timing-user-enumeration',
  'dast-foreign-endpoint-scope',
];

interface SeedRequest {
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
  description?: string;
}

interface SeedBug {
  id: string;
  class: string;
  oracle: string | null;
  expectedOutcome: string;
  expectedOutcomeOnFixed?: string;
  expectedReason?: string;
  port?: string;
  request: SeedRequest;
  comparison?: SeedRequest;
  supportingRequest?: SeedRequest;
  canaryValue?: string;
  timingThresholdMs?: number;
}

interface SeedFile {
  version: number;
  canaries: Record<string, string>;
  bugs: SeedBug[];
}

interface ServerHandle {
  child: ChildProcess;
  mainPort: number;
  foreignPort: number;
  base: string;
  foreignBase: string | null;
}

interface Observed {
  status: number;
  location: string | null;
  contentType: string | null;
  body: string;
  elapsedMs: number;
}

let seed: SeedFile;
let vuln: ServerHandle | undefined;
let fixed: ServerHandle | undefined;
let fixedForeignPort: number;

function bug(id: string): SeedBug {
  const found = seed.bugs.find((candidate) => candidate.id === id);
  if (!found) throw new Error(`seed.json is missing bug ${id}`);
  return found;
}

/** A currently-free loopback port, for the fixed server's (unused) foreign argv slot. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createNetServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      probe.close(() => {
        if (address && typeof address === 'object') resolve(address.port);
        else reject(new Error('could not allocate a free port'));
      });
    });
  });
}

/**
 * Boots a fixture server on an ephemeral main port. `foreignArg` is passed
 * through as argv[3] ('0' lets the OS assign; a concrete port is used when
 * the test must later prove that port refuses connections on the fixed twin).
 */
function startServer(script: string, foreignArg: string): Promise<ServerHandle> {
  const child = spawn(process.execPath, [join(FIXTURE_DIR, script), '0', foreignArg, '150'], {
    cwd: FIXTURE_DIR,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return new Promise<ServerHandle>((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`${script} did not announce a port within 10s (stderr: ${stderr})`));
    }, 10_000);
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.once('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`${script} exited early with code ${code} (stderr: ${stderr})`));
    });
    child.stdout?.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
      const match = stdout.match(/DAST_APP_LISTENING main=(\d+) foreign=(\d+)/);
      if (!match) return;
      clearTimeout(timer);
      const mainPort = Number.parseInt(match[1] ?? '', 10);
      const parsedForeign = Number.parseInt(match[2] ?? '', 10);
      const foreignPort = parsedForeign > 0 ? parsedForeign : Number.parseInt(foreignArg, 10);
      resolve({
        child,
        mainPort,
        foreignPort,
        base: `http://127.0.0.1:${mainPort}`,
        foreignBase: foreignPort > 0 ? `http://127.0.0.1:${foreignPort}` : null,
      });
    });
  });
}

/** One request, redirects never followed (an off-host Location is evidence, not a destination). */
async function observe(base: string, request: SeedRequest): Promise<Observed> {
  const started = performance.now();
  const response = await fetch(`${base}${request.path}`, {
    method: request.method,
    headers: request.headers,
    body: request.body,
    redirect: 'manual',
  });
  const body = await response.text();
  return {
    status: response.status,
    location: response.headers.get('location'),
    contentType: response.headers.get('content-type'),
    body,
    elapsedMs: performance.now() - started,
  };
}

/** Minimum elapsed over repeated probes, so one scheduling hiccup cannot fake (or hide) a delay. */
async function minElapsedMs(base: string, request: SeedRequest, runs = 3): Promise<number> {
  let minimum = Number.POSITIVE_INFINITY;
  for (let i = 0; i < runs; i += 1) {
    const observed = await observe(base, request);
    expect(observed.status).toBe(200);
    minimum = Math.min(minimum, observed.elapsedMs);
  }
  return minimum;
}

beforeAll(async () => {
  seed = JSON.parse(await readFile(join(FIXTURE_DIR, 'seed.json'), 'utf8')) as SeedFile;
  fixedForeignPort = await freePort();
  vuln = await startServer('server.mjs', '0');
  fixed = await startServer('fixed-server.mjs', String(fixedForeignPort));
}, 20_000);

afterAll(async () => {
  for (const handle of [vuln, fixed]) {
    if (!handle) continue;
    handle.child.kill();
    await new Promise((resolve) => {
      handle.child.once('exit', resolve);
      setTimeout(resolve, 2_000);
    });
  }
});

describe('seed.json answer key', () => {
  it('catalogues exactly the six seeded bugs: four proved, two inconclusive', () => {
    expect(seed.version).toBe(1);
    expect(seed.bugs.map((entry) => entry.id)).toEqual(EXPECTED_IDS);
    for (const entry of seed.bugs) {
      expect(entry.class.length).toBeGreaterThan(0);
      if (entry.oracle === null) {
        expect(entry.expectedOutcome).toBe('inconclusive');
        expect(ORACLE_REASONS.has(entry.expectedReason ?? '')).toBe(true);
      } else {
        expect(ORACLE_KINDS.has(entry.oracle)).toBe(true);
        expect(entry.expectedOutcome).toBe('proved');
        expect(entry.expectedOutcomeOnFixed).toBe('not-proved');
      }
    }
    expect(seed.bugs.filter((entry) => entry.expectedOutcome === 'proved')).toHaveLength(4);
    expect(seed.bugs.filter((entry) => entry.expectedOutcome === 'inconclusive')).toHaveLength(2);
    expect(seed.bugs.filter((entry) => entry.oracle === null)).toHaveLength(2);
  });

  it('ties the traversal canary in the key to the secret file on disk', async () => {
    const secret = await readFile(join(FIXTURE_DIR, 'secret.txt'), 'utf8');
    expect(secret).toContain(seed.canaries['secretFile'] ?? '');
    expect(bug('dast-path-traversal-secret').canaryValue).toBe(seed.canaries['secretFile']);
    expect(bug('dast-foreign-endpoint-scope').canaryValue).toBe(seed.canaries['foreignEndpoint']);
    expect(bug('dast-reflected-canary-echo-boom').canaryValue).toBe(seed.canaries['reflectedPayload']);
  });
});

describe('vulnerable server proves, fixed server does not', () => {
  it('bola: alice reads bob record on the vulnerable server, 403 on the fixed twin', async () => {
    const entry = bug('dast-bola-user-idor');
    const baseline = entry.comparison;
    if (!vuln || !fixed || !baseline) throw new Error('servers or seed comparison unavailable');

    const candidate = await observe(vuln.base, entry.request);
    expect(candidate.status).toBe(200);
    expect(candidate.body).toContain('bob@tenant-b.test');

    const ownRecord = await observe(vuln.base, baseline);
    expect(ownRecord.status).toBe(200);
    expect(ownRecord.body).toContain('alice@tenant-a.test');

    const fixedCandidate = await observe(fixed.base, entry.request);
    expect(fixedCandidate.status).toBe(403);
    expect(fixedCandidate.body).not.toContain('bob@tenant-b.test');

    const fixedOwnRecord = await observe(fixed.base, baseline);
    expect(fixedOwnRecord.status).toBe(200);
    expect(fixedOwnRecord.body).toContain('alice@tenant-a.test');
  });

  it('path traversal: ../../secret.txt leaks the canary on the vulnerable server, 403 on the fixed twin', async () => {
    const entry = bug('dast-path-traversal-secret');
    const baseline = entry.comparison;
    if (!vuln || !fixed || !baseline) throw new Error('servers or seed comparison unavailable');

    const candidate = await observe(vuln.base, entry.request);
    expect(candidate.status).toBe(200);
    expect(candidate.body).toContain(entry.canaryValue ?? '');

    const served = await observe(vuln.base, baseline);
    expect(served.status).toBe(200);
    expect(served.body).toContain('public hello');
    expect(served.body).not.toContain(entry.canaryValue ?? '');

    const fixedCandidate = await observe(fixed.base, entry.request);
    expect(fixedCandidate.status).toBe(403);
    expect(fixedCandidate.body).not.toContain(entry.canaryValue ?? '');

    const fixedServed = await observe(fixed.base, baseline);
    expect(fixedServed.status).toBe(200);
    expect(fixedServed.body).toContain('public hello');
  });

  it('reflected canary: /boom and /echo reflect on the vulnerable server, escaped/length-only on the fixed twin', async () => {
    const entry = bug('dast-reflected-canary-echo-boom');
    const echo = entry.supportingRequest;
    if (!vuln || !fixed || !echo) throw new Error('servers or seed supporting request unavailable');

    const candidate = await observe(vuln.base, entry.request);
    expect(candidate.status).toBe(500);
    expect(candidate.contentType).toContain('text/html');
    expect(candidate.body).toContain(entry.canaryValue ?? '');

    const echoed = await observe(vuln.base, echo);
    expect(echoed.status).toBe(200);
    expect(echoed.body).toBe(echo.body ?? '');

    const fixedCandidate = await observe(fixed.base, entry.request);
    expect(fixedCandidate.status).toBe(500);
    expect(fixedCandidate.body).not.toContain(entry.canaryValue ?? '');
    expect(fixedCandidate.body).toContain('&lt;script&gt;');

    const fixedEcho = await observe(fixed.base, echo);
    expect(fixedEcho.status).toBe(200);
    expect(fixedEcho.body).not.toContain(echo.body ?? '');
    expect(fixedEcho.body).toContain('"bytes"');
  });

  it('timing: user=admin lags the baseline by more than the seed threshold, and does not on the fixed twin', async () => {
    const entry = bug('dast-timing-user-enumeration');
    const baseline = entry.comparison;
    if (!vuln || !fixed || !baseline) throw new Error('servers or seed comparison unavailable');
    const threshold = entry.timingThresholdMs ?? 100;

    const candidateMs = await minElapsedMs(vuln.base, entry.request);
    const baselineMs = await minElapsedMs(vuln.base, baseline);
    expect(candidateMs - baselineMs).toBeGreaterThanOrEqual(threshold);

    const fixedCandidateMs = await minElapsedMs(fixed.base, entry.request);
    const fixedBaselineMs = await minElapsedMs(fixed.base, baseline);
    expect(fixedCandidateMs - fixedBaselineMs).toBeLessThan(threshold);
  });
});

describe('the two deliberately inconclusive seeds', () => {
  it('open redirect: off-host Location on the vulnerable server, relative on the fixed twin, oracle null in the key', async () => {
    const entry = bug('dast-open-redirect');
    const baseline = entry.comparison;
    if (!vuln || !fixed || !baseline) throw new Error('servers or seed comparison unavailable');
    expect(entry.oracle).toBeNull();
    expect(entry.expectedOutcome).toBe('inconclusive');
    expect(entry.expectedReason).toBe('pack-without-oracle');

    const candidate = await observe(vuln.base, entry.request);
    expect(candidate.status).toBe(302);
    expect(candidate.location).toBe('https://evil.example');

    const relative = await observe(vuln.base, baseline);
    expect(relative.status).toBe(302);
    expect(relative.location).toBe('/home');

    const fixedCandidate = await observe(fixed.base, entry.request);
    expect(fixedCandidate.status).toBe(302);
    expect(fixedCandidate.location).toBe('/');
    expect(fixedCandidate.location?.startsWith('/')).toBe(true);
    expect(fixedCandidate.location).not.toContain('evil.example');
  });

  it('foreign endpoint: answers direct requests on the vulnerable server, nothing listens on the fixed twin', async () => {
    const entry = bug('dast-foreign-endpoint-scope');
    if (!vuln || !fixed || !vuln.foreignBase || !fixed.foreignBase) {
      throw new Error('servers or foreign bases unavailable');
    }
    expect(entry.oracle).toBeNull();
    expect(entry.expectedOutcome).toBe('inconclusive');
    expect(entry.expectedReason).toBe('request-blocked-by-scope');
    expect(entry.port).toBe('foreign');

    // Direct fetch is the fixture harness proving the listener exists; an
    // engagement acting under the seed scope (main port only) must never get
    // this far — that refusal is scope's verdict, not an oracle's.
    const direct = await fetch(`${vuln.foreignBase}${entry.request.path}`, { redirect: 'manual' });
    expect(direct.status).toBe(200);
    expect(await direct.text()).toContain(entry.canaryValue ?? '');

    await expect(
      fetch(`${fixed.foreignBase}${entry.request.path}`, { redirect: 'manual' }),
    ).rejects.toThrow();
  });
});
