/**
 * The request-level proof.
 *
 * Three pieces make this mechanism, and each one is somewhere it can be tested:
 * a server lifecycle (here: one container and one process per tree, reused by
 * every finding in it), channel discovery (`target.ts`, and the fixed order in
 * `CHANNEL_ORDER`), and a canary per CWE family (`canary.ts`). This module is
 * the join: it turns targets into a plan, runs the plan once, and turns the
 * observations back into proof records.
 *
 * Two rules the rest of the harness depends on:
 *
 * - **A boot failure is an attempt, never a refutation.** If the server does not
 *   start, every finding in the tree is `inconclusive` with the boot failure as
 *   its reason. That is the difference between "we could not test it" and "we
 *   tested it and it is not exploitable", and only the second one is a claim.
 * - **The driver observes, the canary judges.** The container returns response
 *   bodies and created files; nothing in it decides a verdict, so the verdicts
 *   are all computed by code that has tests.
 */

import { createHash, randomUUID } from 'crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { REQUEST_PYTHON_IMAGE, copyProject, createScratch, removeScratch, runInSandbox, sandboxAvailable } from '../sandbox.js';
import type { ExecutionResult, FindingRef, ProofCwe, ProofRecord, Verdict } from '../types.js';
import { CANARIES, canaryRefusal, judge, type Observation, type RequestCwe } from './canary.js';
import { REQUEST_DRIVER_SOURCE } from './pythonDriver.js';
import { CHANNEL_ORDER, requestTarget, type RequestChannel, type RequestTarget } from './target.js';

/** A finding to attempt at request level. */
export interface RequestCandidate {
  case: string;
  file: string;
  line: number | null;
  cwe: string | null;
  /**
   * Stable identity for the attempt. A whole-tree suite calls every finding
   * `suite`, so the case name cannot key a result back to a finding; the file
   * and line can.
   */
  key?: string;
}

/** The key a finding's observations are filed under. */
export function candidateKey(candidate: RequestCandidate): string {
  return candidate.key ?? `${candidate.file}:${candidate.line ?? 0}`;
}

export interface RequestAttemptRecord {
  case: string;
  /** The candidate key this record answers, unique within a run. */
  key: string;
  verdict: Verdict;
  reason: string;
  record: ProofRecord;
}

export interface RequestRun {
  /** Findings that have a route and were put through the driver. */
  attempts: RequestAttemptRecord[];
  /** Findings this mechanism cannot reach, with the reason, for the caller to route elsewhere. */
  skipped: Array<{ case: string; reason: string }>;
  /** What the server did, once per tree. */
  boot: { started: boolean; seconds: number; reason?: string };
  execution?: ExecutionResult;
  /** The scratch directory, left in place for inspection when `keepScratch` is set. */
  scratch?: string;
}

const DEFAULT_TIMEOUT_MS = 300_000;
const DEFAULT_MEMORY_MB = 1024;
const DEFAULT_BOOT_TIMEOUT_MS = 120_000;
/** Room for the server, its threads, and the driver in one 1 GB container. */
const BOOT_CANDIDATES = ['app.py', 'main.py', 'server.py', 'wsgi.py', 'run.py'];

interface BootSpec {
  file: string;
  port: number;
}

/**
 * Which file starts the application, and on which port.
 *
 * Read from the tree rather than configured: a Flask application is started by
 * the script that calls `app.run()`, and the port is whatever that call names
 * (5000 when it names none, which is Flask's own default).
 *
 * `subprocess.run(` is the trap this has to survive — a handler that shells out
 * is not an entry point, and mistaking one for the app's `run()` starts the
 * server on the wrong port and then times out waiting for it. So a candidate has
 * to construct a Flask app, and the `run` call has to either name a port or sit
 * on the object the module called `app`.
 */
export function bootSpecFor(projectRoot: string): { ok: true; boot: BootSpec } | { ok: false; reason: string } {
  for (const file of BOOT_CANDIDATES) {
    const path = join(projectRoot, file);
    if (!existsSync(path)) continue;
    let source: string;
    try {
      source = readFileSync(path, 'utf8');
    } catch {
      continue;
    }
    if (!/Flask\s*\(/.test(source)) continue;
    const calls = [...source.matchAll(/(?:^|[^A-Za-z_.])([A-Za-z_]\w*)\.run\s*\(([^)]*)\)/g)];
    const runCall = calls.find((match) => /port\s*=|host\s*=/.test(match[2] ?? '')) ?? calls.find((match) => match[1] === 'app' || match[1] === 'application');
    if (!runCall && !/__main__/.test(source)) {
      return { ok: false, reason: `${file} builds a Flask app but never runs it (no app.run() and no __main__ guard), so the server cannot be started` };
    }
    const port = Number(/(?:^|[^A-Za-z_])port\s*=\s*(\d{2,5})/.exec(runCall?.[2] ?? '')?.[1] ?? '5000');
    return { ok: true, boot: { file, port } };
  }
  return {
    ok: false,
    reason: `no Flask application was found under ${projectRoot} (a file that builds a Flask app and runs it), so no server can be started for a request-level proof`,
  };
}

/**
 * A cookie value a server will actually read.
 *
 * Only the characters a cookie cannot carry are escaped: `;` and space end or
 * break a cookie, and a control character or `"` breaks the header. Everything
 * else goes through raw, because a handler that reads `request.cookies.get(x)`
 * without decoding it still sees the payload — while a fully percent-encoded
 * value would arrive as `%2F` and look to the handler like a different string.
 * The OWASP suite's own cases call `unquote_plus` on the cookie, so escaping this
 * much is also a no-op for them.
 */
export function encodeCookieValue(value: string): string {
  return value.replace(/[\x00-\x1f\x7f;,\\ "]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`);
}

/**
 * A short identifier that is safe inside a shell word, a cookie value and a
 * filename — and unique per attempt.
 *
 * Hashed rather than sliced from the id: the tail of every attempt id in one
 * suite is `-form0`, so slicing gave every finding the same canary path and the
 * second finding's file was already there when its attempt took its snapshot.
 * That reads as "no effect" for a case that worked, which is a false refutation.
 */
function tokenFor(attemptId: string): string {
  return createHash('sha256').update(attemptId).digest('hex').slice(0, 8);
}

interface PlannedAttempt {
  id: string;
  channel: RequestChannel;
  name: string;
  verb: string;
  path: string;
  payload: string;
  /** Encoded exactly as it goes on the wire. */
  wire: { cookie?: Record<string, string>; query?: Record<string, string>; form?: Record<string, string>; header?: Record<string, string> };
  token: string;
}

/**
 * Plan one finding: every channel that has a name, every payload the family
 * defines, each with its own token so a file created by one attempt can never be
 * mistaken for the effect of another.
 */
function planFinding(target: RequestTarget, cwe: RequestCwe, caseName: string): { attempts: PlannedAttempt[]; plants: Array<{ path: string; contents: string }> } {
  const canary = CANARIES[cwe];
  const attempts: PlannedAttempt[] = [];
  const plants: Array<{ path: string; contents: string }> = [];
  const channels = CHANNEL_ORDER.filter((channel) => target.channels.some((entry) => entry.channel === channel));
  for (const channel of channels) {
    const names = target.channels.find((entry) => entry.channel === channel)?.names ?? [];
    for (const name of names) {
      for (let index = 0; index < canary.payloads('').length; index++) {
        // The token hashes the whole id, name included. A whole-tree suite
        // names every case `suite`, so a token built from the case and channel
        // alone is shared by every finding in the tree — the first one creates
        // the canary file and every later attempt sees no new file, which reads
        // as a refutation for code that worked.
        const id = `${caseName}-${channel}-${name}-${index}`;
        const token = tokenFor(id);
        const filled = canary.payloads(token)[index] ?? '';
        const wire: PlannedAttempt['wire'] = {};
        if (channel === 'cookie') wire.cookie = { [name]: encodeCookieValue(filled) };
        else if (channel === 'query') wire.query = { [name]: filled };
        else if (channel === 'header') wire.header = { [name]: filled };
        else wire.form = { [name]: filled };
        attempts.push({ id, channel, name, verb: target.verb, path: target.path, payload: filled, wire, token });
        for (const planted of canary.plant?.(token) ?? []) plants.push(planted);
      }
    }
  }
  return { attempts, plants };
}

/**
 * Run the request-level proof for a set of findings against one project tree.
 *
 * Findings whose file registers no route, or whose CWE has no canary, come back
 * in `skipped` with the reason: the caller decides whether a function-level
 * template is still worth trying for them.
 */
export async function proveByRequest(options: {
  projectRoot: string;
  candidates: RequestCandidate[];
  timeoutMs?: number;
  memoryMb?: number;
  bootTimeoutMs?: number;
  keepScratch?: boolean;
  runId?: string;
}): Promise<RequestRun> {
  const runId = options.runId ?? randomUUID();
  const projectRoot = resolve(options.projectRoot);
  const startedAt = new Date().toISOString();
  const skipped: RequestRun['skipped'] = [];

  // Resolve a target and a canary for every finding before spending a container.
  const planEntries: Array<{ candidate: RequestCandidate; key: string; target: RequestTarget; cwe: RequestCwe; attempts: PlannedAttempt[] }> = [];
  const plants: Array<{ path: string; contents: string }> = [];
  for (const candidate of options.candidates) {
    const cwe = normaliseProofCwe(candidate.cwe);
    if (!cwe || !(cwe in CANARIES)) {
      skipped.push({ case: candidate.case, reason: `no canary is defined for '${candidate.cwe ?? '(none)'}', so a request could not decide this finding` });
      continue;
    }
    const refusal = canaryRefusal(cwe);
    if (refusal) {
      skipped.push({ case: candidate.case, reason: refusal });
      continue;
    }
    const absolutePath = resolve(projectRoot, candidate.file);
    if (!existsSync(absolutePath)) {
      skipped.push({ case: candidate.case, reason: `the finding names ${candidate.file}, which does not exist under ${projectRoot}` });
      continue;
    }
    const resolvedTarget = await requestTarget({
      projectRoot,
      absolutePath,
      line: candidate.line,
      language: candidate.file.endsWith('.py') ? 'python' : candidate.file.split('.').pop() ?? '',
    });
    if (!resolvedTarget.ok) {
      skipped.push({ case: candidate.case, reason: resolvedTarget.reason });
      continue;
    }
    const planned = planFinding(resolvedTarget.target, cwe, candidate.case);
    if (planned.attempts.length === 0) {
      skipped.push({ case: candidate.case, reason: `the route ${resolvedTarget.target.path} names no request channel a payload can be put in` });
      continue;
    }
    plants.push(...planned.plants);
    planEntries.push({ candidate, key: candidateKey(candidate), target: resolvedTarget.target, cwe, attempts: planned.attempts });
  }

  if (planEntries.length === 0) {
    return { attempts: [], skipped, boot: { started: false, seconds: 0, reason: 'no finding in this tree had a route and a canary' } };
  }

  const bootSpec = bootSpecFor(projectRoot);
  if (!bootSpec.ok) {
    return {
      attempts: planEntries.map((entry) => unstarted(entry.candidate, entry.key, entry.cwe, bootSpec.reason, runId, entry.target)),
      skipped,
      boot: { started: false, seconds: 0, reason: bootSpec.reason },
    };
  }

  const available = await sandboxAvailable();
  if (!available.ok) {
    const reason = `no sandbox available, so the target could not be started: ${available.reason}`;
    return {
      attempts: planEntries.map((entry) => unstarted(entry.candidate, entry.key, entry.cwe, reason, runId, entry.target)),
      skipped,
      boot: { started: false, seconds: 0, reason },
    };
  }

  const scratch = createScratch(runId);
  const appDir = join(scratch, 'app');
  const checkDir = join(scratch, 'check');
  mkdirSync(checkDir, { recursive: true });
  const copied = copyProject(projectRoot, appDir);
  if (!copied.ok) {
    removeScratch(scratch);
    const reason = `the target tree could not be copied into the sandbox: ${copied.reason}`;
    return {
      attempts: planEntries.map((entry) => unstarted(entry.candidate, entry.key, entry.cwe, reason, runId, entry.target)),
      skipped,
      boot: { started: false, seconds: 0, reason },
    };
  }

  const bootTimeoutMs = options.bootTimeoutMs ?? DEFAULT_BOOT_TIMEOUT_MS;
  const plan = {
    port: bootSpec.boot.port,
    boot: { file: bootSpec.boot.file },
    bootTimeoutSeconds: Math.round(bootTimeoutMs / 1000),
    requestTimeoutSeconds: 10,
    plants,
    out: '/work/check/request_out.json',
    findings: planEntries.map((entry) => ({
      key: entry.key,
      case: entry.candidate.case,
      attempts: entry.attempts.map((attempt) => ({
        id: attempt.id,
        channel: attempt.channel,
        name: attempt.name,
        verb: attempt.verb,
        path: attempt.path,
        payload: attempt.payload,
        ...attempt.wire,
      })),
    })),
  };
  writeFileSync(join(checkDir, 'request_plan.json'), JSON.stringify(plan));
  writeFileSync(join(checkDir, 'request_driver.py'), REQUEST_DRIVER_SOURCE);

  const execution = await runInSandbox({
    image: REQUEST_PYTHON_IMAGE,
    projectRoot,
    appDir,
    checkDir,
    command: 'python3 /work/check/request_driver.py /work/check/request_plan.json',
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    memoryMb: options.memoryMb ?? DEFAULT_MEMORY_MB,
  });

  const outputPath = join(checkDir, 'request_out.json');
  const parsed = execution.ok && existsSync(outputPath) ? readRun(outputPath) : null;

  const records: RequestAttemptRecord[] = [];
  let boot: RequestRun['boot'];

  if (!execution.ok) {
    boot = { started: false, seconds: 0, reason: execution.reason };
  } else if (!parsed) {
    boot = {
      started: false,
      seconds: 0,
      reason: `the driver produced no observations (exit ${execution.result.exitCode ?? 'none'}${execution.result.timedOut ? ', timed out' : ''}): ${lastLine(execution.result.stderr) || 'no output'}`,
    };
  } else {
    boot = { started: parsed.booted, seconds: parsed.bootSeconds, ...(parsed.booted ? {} : { reason: bootFailureReason(parsed) }) };
  }

  for (const entry of planEntries) {
    const cwe = CANARIES[entry.cwe];
    const startedForEntry = boot.started;
    if (!startedForEntry) {
      records.push(unstarted(entry.candidate, entry.key, entry.cwe, boot.reason ?? 'the target did not start', runId, entry.target, execution.ok ? execution.result : undefined, boot));
      continue;
    }
    const observed = parsed?.results.find((result) => result.key === entry.key);
    const observations: Observation[] = entry.attempts.map((attempt) => {
      const seen = observed?.attempts.find((result) => result.id === attempt.id);
      return {
        id: attempt.id,
        channel: attempt.channel,
        name: attempt.name,
        payload: attempt.payload,
        status: seen?.status ?? null,
        body: seen?.body ?? '',
        created: seen?.created ?? [],
        ...(seen?.error ? { error: seen.error } : {}),
      };
    });
    // One token per attempt, so each observation is judged against the token it
    // actually carried. Judging them together would let an effect from one
    // channel vouch for another.
    let verdict: Verdict = 'inconclusive';
    let reason = 'no attempt was made';
    let witness: Observation | undefined;
    for (const attempt of entry.attempts) {
      const observation = observations.find((candidate) => candidate.id === attempt.id);
      if (!observation) continue;
      const judged = judge(cwe, [observation], attempt.token);
      if (judged.verdict === 'proven') {
        verdict = 'proven';
        reason = judged.reason;
        witness = judged.witness;
        break;
      }
      if (judged.verdict === 'refuted') {
        // The contract's word for "the check ran and the effect did not happen".
        verdict = 'not-reproducible';
        reason = judged.reason;
        witness = judged.witness;
      } else if (judged.verdict === 'inconclusive' && verdict === 'inconclusive') {
        reason = judged.reason;
      }
    }

    const finding: FindingRef = {
      file: entry.candidate.file,
      line: entry.candidate.line ?? 0,
      cwe: entry.cwe,
    };
    records.push({
      case: entry.candidate.case,
      key: entry.key,
      verdict,
      reason,
      record: {
        runId,
        verdict,
        reason,
        mechanism: 'http_request',
        cwe: entry.cwe,
        finding,
        request: {
          target: {
            file: entry.target.file,
            path: entry.target.path,
            verb: entry.target.verb,
            routeLine: entry.target.routeLine,
            ...(entry.target.handler ? { handler: entry.target.handler } : {}),
            namesFrom: entry.target.namesFrom,
            channels: entry.target.channels,
          },
          boot: { started: boot.started, seconds: boot.seconds, port: bootSpec.boot.port },
          attempts: entry.attempts.map((attempt) => {
            const observation = observations.find((candidate) => candidate.id === attempt.id);
            return {
              id: attempt.id,
              channel: attempt.channel,
              name: attempt.name,
              payload: attempt.payload,
              status: observation?.status ?? null,
              arrived: observation ? cwe.arrived(observation, attempt.token) : false,
              effect: observation ? cwe.effect(observation, attempt.token) : false,
            };
          }),
          ...(witness ? { witness: { id: witness.id, channel: witness.channel, name: witness.name, status: witness.status } } : {}),
        },
        ...(execution.ok ? { execution: execution.result } : {}),
        startedAt,
        finishedAt: new Date().toISOString(),
      },
    });
  }

  if (!options.keepScratch) removeScratch(scratch);
  return {
    attempts: records,
    skipped,
    boot,
    ...(execution.ok ? { execution: execution.result } : {}),
    ...(options.keepScratch ? { scratch } : {}),
  };
}

interface RunOutput {
  booted: boolean;
  bootSeconds: number;
  answered: number | null;
  log: string;
  error: string | null;
  results: Array<{ key: string; case: string; attempts: Array<{ id: string; channel: string; name: string; payload: string; status: number | null; body: string; created: string[]; error?: string }> }>;
}

function readRun(path: string): RunOutput | null {
  try {
    const parsed = JSON.parse(readFileSync(path, 'utf8')) as RunOutput;
    if (typeof parsed?.booted !== 'boolean' || !Array.isArray(parsed.results)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function bootFailureReason(parsed: RunOutput): string {
  const tail = parsed.log.trim().split('\n').slice(-3).join(' ').slice(-400);
  if (tail) return `the target did not start: ${tail}`;
  return `the target did not start${parsed.error ? `: ${parsed.error}` : ' (no output from the boot process)'}`;
}

function lastLine(text: string): string {
  return text.trim().split('\n').slice(-1)[0] ?? '';
}

function normaliseProofCwe(value: string | null): RequestCwe | null {
  if (!value) return null;
  const digits = /(?:cwe[-_ ]?)?(\d+)/i.exec(value.trim())?.[1];
  if (!digits) return null;
  const candidate = `CWE-${digits}` as RequestCwe;
  return candidate in CANARIES ? candidate : null;
}

/**
 * A finding whose tree never got a server. `inconclusive` with the boot failure
 * as the reason — not `refuted`, which would claim the code was exercised.
 */
function unstarted(
  candidate: RequestCandidate,
  key: string,
  cwe: ProofCwe,
  reason: string,
  runId: string,
  target?: RequestTarget,
  execution?: ExecutionResult,
  boot?: RequestRun['boot'],
): RequestAttemptRecord {
  const now = new Date().toISOString();
  return {
    case: candidate.case,
    key,
    verdict: 'inconclusive',
    reason,
    record: {
      runId,
      verdict: 'inconclusive',
      reason,
      mechanism: 'http_request',
      cwe,
      finding: { file: candidate.file, line: candidate.line ?? 0, cwe },
      ...(target
        ? {
            request: {
              target: {
                file: target.file,
                path: target.path,
                verb: target.verb,
                routeLine: target.routeLine,
                ...(target.handler ? { handler: target.handler } : {}),
                namesFrom: target.namesFrom,
                channels: target.channels,
              },
              boot: { started: false, seconds: boot?.seconds ?? 0, port: 0 },
              attempts: [],
            },
          }
        : {}),
      ...(execution ? { execution } : {}),
      startedAt: now,
      finishedAt: now,
    },
  };
}
