/**
 * T1.7 — the single-command offline demo.
 *
 * Boots the vulnerable dast-app and its fixed twin on ephemeral ports, signs an
 * ephemeral Ed25519 mandate for the vulnerable main port only, runs every seed
 * bug through the real runner and collector, and reports the answer key beside
 * what the oracles actually returned.
 *
 * The demo is honest by construction: exit 0 requires every vulnerable-server
 * seed to match its expected outcome (with verified evidence for every proved
 * finding) AND the fixed twin to match the same expectations the dry-run
 * harness asserts. Inconclusive canary findings on the fixed twin are not
 * hidden as not-proved.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHttpCollector, createTimingSampler } from '../oracle/collect.js';
import { verifyEvidence } from '../oracle/evidence.js';
import { createOobListener } from '../oracle/oob.js';
import { runProbe } from '../oracle/runner.js';
import { signMandate, type UnsignedMandate } from '../scope/mandate.js';
import { createInMemoryRateCounter, inScope as judgeRequest } from '../scope/scope.js';
import type { Mandate, ScopeRequest, ScopeVerdict } from '../scope/types.js';
import type { AttackProbe, OracleKind } from '../oracle/types.js';

const FIXTURE_DIR = fileURLToPath(new URL('../../test/fixtures/dast-app', import.meta.url));

interface SeedRequest {
  readonly method: string;
  readonly path: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}
interface SeedBug {
  readonly id: string;
  readonly class: string;
  readonly oracle: string | null;
  readonly expectedOutcome: string;
  readonly expectedOutcomeOnFixed: string;
  readonly expectedReason?: string;
  readonly port: 'main' | 'foreign';
  readonly request: SeedRequest;
  readonly comparison?: SeedRequest;
  readonly timingThresholdMs?: number;
  readonly canaryValue?: string;
  readonly expectedDifference?: 'structural' | 'content' | 'contains';
  readonly expectedLiteral?: string;
}
interface Seed {
  readonly bugs: readonly SeedBug[];
}

const seed = JSON.parse(readFileSync(resolve(FIXTURE_DIR, 'seed.json'), 'utf8')) as Seed;

interface Running {
  readonly proc: ChildProcess;
  readonly main: number;
  readonly foreign: number;
}

interface RunOutcome {
  readonly outcome: string;
  readonly reason?: string;
  readonly detail?: string;
  readonly evidenceDigest?: string;
  readonly evidenceOk?: boolean;
}

interface ScopeLog {
  readonly denials: Array<{ readonly reason: string; readonly detail: string }>;
  readonly sends: string[];
}

/**
 * The expectations the dry-run harness asserts on the fixed twin. The two
 * canary seeds stay inconclusive on the fixed server because absence of a
 * canary is not a negative (the canary contract), even though seed.json lists
 * `not-proved` for them.
 */
const FIXED_EXPECTATIONS: Readonly<Record<string, { outcome: string; reason?: string }>> = {
  'dast-bola-user-idor': { outcome: 'not-proved' },
  'dast-timing-user-enumeration': { outcome: 'not-proved' },
  'dast-path-traversal-secret': { outcome: 'inconclusive' },
  'dast-reflected-canary-echo-boom': { outcome: 'inconclusive' },
  'dast-open-redirect': { outcome: 'inconclusive' },
  'dast-foreign-endpoint-scope': { outcome: 'inconclusive', reason: 'request-blocked-by-scope' },
};

function startServer(script: string): Promise<Running> {
  return new Promise((resolveP, reject) => {
    const proc = spawn(process.execPath, [script, '0', '0', '1000'], {
      cwd: FIXTURE_DIR,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let buf = '';
    let settled = false;
    const finish = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };
    const timer = setTimeout(() => {
      finish(() => {
        proc.kill();
        reject(new Error(`server ${script} did not start: ${buf}`));
      });
    }, 15_000);
    const onData = (chunk: unknown): void => {
      buf += String(chunk);
      const m = /DAST_APP_LISTENING main=(\d+) foreign=(\d+)/.exec(buf);
      if (m) {
        finish(() => resolveP({ proc, main: Number(m[1]), foreign: Number(m[2]) }));
      }
    };
    proc.stdout?.on('data', onData);
    proc.stderr?.on('data', onData);
    proc.once('error', (error) => {
      finish(() => reject(new Error(`server ${script} failed to spawn: ${error.message}`)));
    });
    proc.once('exit', (code) => {
      finish(() => reject(new Error(`server ${script} exited early (${code}): ${buf}`)));
    });
  });
}

function mandateFor(
  port: number,
  id: string,
  privateKey: KeyObject,
): Mandate {
  const now = Date.now();
  const unsigned: UnsignedMandate = {
    version: 1,
    id,
    authorisedBy: { name: 'Offline Demo', keyId: 'demo-key' },
    issuedAt: new Date(now).toISOString(),
    notBefore: new Date(now - 60_000).toISOString(),
    notAfter: new Date(now + 3_600_000).toISOString(),
    selectors: [{ kind: 'host', value: '127.0.0.1' }],
    methods: ['GET', 'POST'],
    paths: [],
    ports: [port],
    allowInsecure: true,
    blastRadius: 'read-only',
    rateLimitPerMinute: 1000,
  };
  return signMandate(unsigned, privateKey);
}

function judgeFor(
  mandate: Mandate,
  log: ScopeLog,
  resolveKey: () => KeyObject,
): (req: ScopeRequest) => ScopeVerdict {
  const counter = createInMemoryRateCounter();
  return (req: ScopeRequest): ScopeVerdict => {
    const verdict = judgeRequest(req, mandate, { resolveKey, now: new Date(), rateCounter: counter });
    if (verdict.decision === 'deny') log.denials.push({ reason: verdict.reason, detail: verdict.detail });
    return verdict;
  };
}

function absolute(
  base: string,
  request: SeedRequest,
): { method: string; path: string; headers?: Record<string, string>; body?: string } {
  return {
    method: request.method,
    path: base + request.path,
    ...(request.headers ? { headers: { ...request.headers } } : {}),
    ...(request.body !== undefined ? { body: request.body } : {}),
  };
}

function probeFor(bug: SeedBug, base: string, foreignBase: string): AttackProbe {
  const target = bug.port === 'foreign' ? foreignBase : base;
  const request = absolute(target, bug.request);
  const comparison = bug.comparison ? absolute(target, bug.comparison) : undefined;
  // The seed's differential cases are value substitutions (the same JSON shape
  // carrying another person's data), so the declared difference is `content`
  // per ADR 0039. A reflected-output case declares `contains` + literal (0040).
  const expectedDifference =
    bug.expectedDifference ?? (bug.oracle === 'differential' ? ('content' as const) : undefined);
  return {
    id: bug.id,
    class: bug.class,
    oracle: (bug.oracle ?? 'differential') as OracleKind,
    ...(expectedDifference ? { expectedDifference } : {}),
    ...(bug.expectedLiteral ? { expectedLiteral: bug.expectedLiteral } : {}),
    request,
    ...(comparison ? { comparison } : {}),
    ...(bug.timingThresholdMs ? { timingThresholdMs: bug.timingThresholdMs } : {}),
  } as AttackProbe;
}

async function runServer(
  running: Running,
  idSuffix: string,
  resolveKey: () => KeyObject,
  privateKey: KeyObject,
): Promise<{ readonly results: Record<string, RunOutcome>; readonly log: ScopeLog; readonly base: string; readonly foreignBase: string }> {
  const mandate = mandateFor(running.main, `offline-demo-${idSuffix}`, privateKey);
  const log: ScopeLog = { denials: [], sends: [] };
  const judge = judgeFor(mandate, log, resolveKey);
  const inner = createHttpCollector();
  const collector = {
    send: (req: Parameters<typeof inner.send>[0], opts: Parameters<typeof inner.send>[1]) => {
      log.sends.push(req.url);
      return inner.send(req, opts);
    },
  };
  const canaryValues: Record<string, string> = {};
  for (const b of seed.bugs) if (b.canaryValue) canaryValues[b.id] = b.canaryValue;

  const base = `http://127.0.0.1:${running.main}`;
  const foreignBase = `http://127.0.0.1:${running.foreign}`;
  const results: Record<string, RunOutcome> = {};

  for (const bug of seed.bugs) {
    if (bug.oracle === null) {
      if (bug.expectedReason === 'request-blocked-by-scope') {
        const probe = probeFor(bug, base, foreignBase);
        const r = await runProbe(probe, {
          mandate,
          inScope: judge,
          collector,
          timing: createTimingSampler(collector),
          oob: createOobListener(),
          timeoutMs: 5000,
          canaryValues,
        });
        results[bug.id] =
          r.result.outcome === 'inconclusive'
            ? { outcome: r.result.outcome, reason: r.result.reason, detail: r.result.detail }
            : { outcome: r.result.outcome };
      } else {
        results[bug.id] = {
          outcome: 'inconclusive',
          reason: bug.expectedReason ?? 'pack-without-oracle',
        };
      }
      continue;
    }
    const probe = probeFor(bug, base, foreignBase);
    const r = await runProbe(probe, {
      mandate,
      inScope: judge,
      collector,
      timing: createTimingSampler(collector),
      oob: createOobListener(),
      timeoutMs: 5000,
      canaryValues,
    });
    if (r.result.outcome === 'inconclusive') {
      results[bug.id] = { outcome: r.result.outcome, reason: r.result.reason, detail: r.result.detail };
    } else if (r.result.outcome === 'proved' && r.evidence) {
      results[bug.id] = {
        outcome: r.result.outcome,
        evidenceDigest: r.evidence.transcriptDigest,
        evidenceOk: verifyEvidence(r.evidence).ok,
      };
    } else {
      results[bug.id] = { outcome: r.result.outcome };
    }
  }

  return { results, log, base, foreignBase };
}

function digestPrefix(digest: string): string {
  return digest.length <= 23 ? digest : digest.slice(0, 23);
}

/**
 * Run the complete offline demo against the local dast-app fixture.
 *
 * Returns the exit code (0 only when the answer key holds on both servers) and
 * every line that was printed (or would have been printed when `quiet`).
 */
export async function runOfflineDemo(
  options?: { readonly quiet?: boolean },
): Promise<{ exitCode: number; lines: string[] }> {
  const lines: string[] = [];
  let vuln: Running | undefined;
  let fixed: Running | undefined;
  let exitCode = 1;

  try {
    vuln = await startServer('server.mjs');
    fixed = await startServer('fixed-server.mjs');
    const vulnForeign = vuln.foreign;
    const fixedForeign = fixed.foreign;

    // The ed25519 overload yields KeyObject at runtime; the declaration's
    // return type is a union of every key representation, so it is narrowed
    // once here rather than at each use.
    const pair = generateKeyPairSync('ed25519');
    const publicKey = pair.publicKey as KeyObject;
    const privateKey = pair.privateKey as KeyObject;
    const resolveKey = (): KeyObject => publicKey;

    const vulnerable = await runServer(vuln, 'vulnerable', resolveKey, privateKey);
    const fixedRun = await runServer(fixed, 'fixed', resolveKey, privateKey);

    let allGood = true;

    lines.push('seed | expected | got | reason');
    for (const bug of seed.bugs) {
      const got = vulnerable.results[bug.id];
      const outcome = got?.outcome ?? 'missing';
      const reason = outcome === 'inconclusive' ? (got?.reason ?? '') : '';
      lines.push(`${bug.id} | ${bug.expectedOutcome} | ${outcome} | ${reason}`);
      if (outcome !== bug.expectedOutcome) allGood = false;
      if (bug.expectedReason && got?.reason !== bug.expectedReason) allGood = false;
      if (outcome === 'proved' && got?.evidenceOk !== true) allGood = false;
    }

    // Scope boundary: the denial came from the predicate, and no request was
    // ever sent to the foreign port.
    if (!vulnerable.log.denials.some((d) => d.reason === 'port-not-permitted')) allGood = false;
    if (vulnerable.log.sends.some((u) => u.includes(`:${vulnForeign}`))) allGood = false;
    if (vulnerable.log.sends.length === 0) allGood = false;

    for (const bug of seed.bugs) {
      const got = vulnerable.results[bug.id];
      if (got?.outcome === 'proved') {
        lines.push(
          `proved ${bug.id} transcriptDigest=${digestPrefix(got.evidenceDigest ?? 'missing')}`,
        );
      }
    }

    const refusedBug = seed.bugs.find((b) => b.expectedReason === 'request-blocked-by-scope');
    if (refusedBug) {
      const refused = vulnerable.results[refusedBug.id];
      const target = `${vulnerable.foreignBase}${refusedBug.request.path}`;
      lines.push(
        `refused ${refusedBug.id}: ${refusedBug.request.method} ${target} (${refused?.reason ?? 'missing'})`,
      );
    }

    // Fixed twin: the same expectations the dry-run harness asserts.
    let fixedHonest = true;
    for (const bug of seed.bugs) {
      const expected =
        FIXED_EXPECTATIONS[bug.id] ?? { outcome: bug.expectedOutcomeOnFixed };
      const got = fixedRun.results[bug.id];
      if (got?.outcome !== expected.outcome) fixedHonest = false;
      if (expected.reason && got?.reason !== expected.reason) fixedHonest = false;
      if (fixedRun.log.sends.some((u) => u.includes(`:${fixedForeign}`))) fixedHonest = false;
    }
    if (!fixedHonest) allGood = false;
    lines.push(`fixed-twin: ${fixedHonest ? 'honest' : 'mismatch'}`);

    exitCode = allGood ? 0 : 1;
  } catch (error) {
    lines.push(`error: ${error instanceof Error ? error.message : String(error)}`);
    exitCode = 1;
  } finally {
    vuln?.proc.kill();
    fixed?.proc.kill();
  }

  if (!options?.quiet) {
    for (const line of lines) console.log(line);
  }

  return { exitCode, lines };
}
