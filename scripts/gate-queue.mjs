#!/usr/bin/env node
//
// The gate queue: one machine runs `scripts/local-gate.sh` serially, and every
// thread reads its verdict from a file instead of running the gate itself.
//
//   gate-queue enqueue --sha <sha> [--branch <b>] [--note <t>]   submit
//   gate-queue run [--drain] [--serve [--idle-exit <s>]]          work the queue
//   gate-queue wait --sha <sha> [--timeout <s>] [--strict]        block on a verdict
//   gate-queue status [--json]                                    queue and verdicts
//   gate-queue show --sha <sha>                                   one verdict
//   gate-queue cancel --sha <sha>                                 drop a request
//
// Why a queue and not a gate per thread
// ------------------------------------
// The gate is ten to twelve minutes of CPU: install, lint, two typechecks, a build,
// the whole suite, the Rust workspace, the native addon, a Docker image and a health
// check. Eight threads running it at once on eight machines means eight copies of
// that work competing for the same memory pool. One machine running the same work
// serially, with the compiler cache, the package store and the image layers kept
// between runs, does it in less total time and finishes the queue sooner.
//
// What the queue gates
// --------------------
// Exactly the commit it is handed, checked out detached in one long-lived tree. It
// does not rebase, retry, fix or merge. It runs the gate script that the commit
// itself carries, which is what CI does with the workflow a pull request carries,
// and records that script's blob sha in the verdict so a reader can tell which gate
// produced the answer.
//
// What a verdict says
// -------------------
// `pass` when every check ran and passed, `pass_with_skips` when none failed but
// some did not run, `fail` otherwise. Every check that did not run is `not_run` with
// the reason, and the verdict line names them. A run that died before the gate wrote
// its summary produces `incomplete`, never a pass: an absent result is not a clean
// one.
//
// Where a thread waits
// --------------------
// On `handoffs/gate-queue/<sha>.json` in the drive. `gate-queue wait` polls that
// file, so a waiting thread holds no machine and needs no access to the gate
// machine. The file is written atomically after the gate finishes.
//
// Configuration (all optional)
// ----------------------------
//   ARNIKO_GATE_QUEUE_DIR   state, caches and the checkout. Default ~/.capy/work/gate-queue
//   ARNIKO_GATE_DRIVE       the drive that holds verdicts. Default ~/.capy/drive/captain-arniko
//   ARNIKO_GATE_REMOTE      the repository the queue fetches from.
//                           Default <drive>/repo/arniko-v5.git
//   ARNIKO_GATE_SCRIPT      the gate, relative to the checkout. scripts/local-gate.sh
//   ARNIKO_GATE_MAX_SECONDS how long one gate may run before it is killed. Default 2400
//
// Warm state lives inside the state directory: node_modules and the Rust target
// directory inside the checkout, the pnpm store and the calibration binaries beside
// it. Deleting the directory is a cold start.

import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  linkSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createWriteStream } from 'node:fs';
import os from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCHEMA = 'arniko-gate-verdict/1';
const REQUEST_SCHEMA = 'arniko-gate-request/1';
const LOCK_STALE_SECONDS = 6 * 60 * 60;

const HOME = os.homedir();
const DEFAULTS = {
  state: process.env.ARNIKO_GATE_QUEUE_DIR || join(HOME, '.capy/work/gate-queue'),
  drive: process.env.ARNIKO_GATE_DRIVE || join(HOME, '.capy/drive/captain-arniko'),
  remote: process.env.ARNIKO_GATE_REMOTE || '',
  script: process.env.ARNIKO_GATE_SCRIPT || 'scripts/local-gate.sh',
  maxSeconds: Number(process.env.ARNIKO_GATE_MAX_SECONDS || 2400),
};

function usage(code = 0) {
  const header = readFileSync(new URL(import.meta.url), 'utf8').split('\n');
  const end = header.findIndex((line, i) => i > 0 && !line.startsWith('//'));
  process.stdout.write(`${header.slice(1, end).join('\n').replace(/^\/\/ ?/gm, '')}\n`);
  process.exit(code);
}

function parseFlags(argv) {
  const flags = Object.create(null);
  const rest = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      rest.push(arg);
      continue;
    }
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) {
      flags[key] = true;
      continue;
    }
    flags[key] = next;
    i += 1;
  }
  return { flags, rest };
}

function config(flags) {
  const drive = resolve(flags.drive || DEFAULTS.drive);
  return {
    state: resolve(flags.state || DEFAULTS.state),
    drive,
    remote: resolve(flags.remote || DEFAULTS.remote || join(drive, 'repo/arniko-v5.git')),
    script: flags.gate || DEFAULTS.script,
    verdictDir: join(drive, 'handoffs/gate-queue'),
    maxSeconds: Number(flags['max-seconds'] || DEFAULTS.maxSeconds),
  };
}

const paths = (cfg) => ({
  // Requests, verdicts and the queue's own published state live on the drive, so a
  // thread on any machine submits and reads without touching the gate machine's
  // disk. The checkout, the logs and the lock stay local: they are that machine's.
  requests: join(cfg.verdictDir, 'requests'),
  done: join(cfg.verdictDir, 'done'),
  failed: join(cfg.verdictDir, 'failed'),
  logs: join(cfg.state, 'logs'),
  tree: join(cfg.state, 'tree'),
  scanners: join(cfg.state, 'cache/scanners'),
  lock: join(cfg.state, 'lock.json'),
  queueState: join(cfg.verdictDir, 'queue.json'),
  history: join(cfg.state, 'history.jsonl'),
});

function ensureDirs(cfg) {
  const p = paths(cfg);
  for (const dir of [p.requests, p.done, p.failed, p.logs, cfg.verdictDir]) mkdirSync(dir, { recursive: true });
  return p;
}

// A write a reader can trust: the reader either sees the old file or the whole new
// one, never half of either. Same directory, so the rename stays within one
// filesystem and the drive sync sees one complete file.
function writeAtomic(file, contents) {
  mkdirSync(dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  writeFileSync(tmp, contents);
  renameSync(tmp, file);
}

function readJson(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function short(sha) {
  return String(sha).slice(0, 7);
}

function nowIso() {
  return new Date().toISOString();
}

function validSha(sha) {
  return typeof sha === 'string' && /^[0-9a-f]{7,40}$/i.test(sha);
}

function gate(cfg, args) {
  // Always the queue's own checkout. Resolving this from anywhere else is how a
  // verdict gets written about a tree nobody asked for.
  const tree = paths(cfg).tree;
  return new Promise((resolveRun) => {
    const child = spawn('git', ['-C', tree, ...args]);
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => {
      out += d;
    });
    child.stderr.on('data', (d) => {
      err += d;
    });
    child.on('close', (code) => resolveRun({ code, out: out.trim(), err: err.trim() }));
  });
}

// ---------------------------------------------------------------- the checkout

// One tree, kept between runs. A fresh clone per run would throw away the thing
// this queue exists to keep: `node_modules` hard-linked from the warm store, so the
// install step is a lockfile check rather than a download.
async function prepareTree(cfg, sha, log) {
  const p = paths(cfg);
  if (!existsSync(join(p.tree, '.git'))) {
    if (existsSync(p.tree)) rmSync(p.tree, { recursive: true, force: true });
    log(`cloning ${cfg.remote} into ${p.tree}`);
    const cloned = await new Promise((resolveRun) => {
      const child = spawn('git', ['clone', '--quiet', '--no-checkout', cfg.remote, p.tree]);
      let err = '';
      child.stderr.on('data', (d) => {
        err += d;
      });
      child.on('close', (code) => resolveRun({ code, err: err.trim() }));
    });
    if (cloned.code !== 0) {
      return {
        ok: false,
        reason: `the queue could not clone ${cfg.remote}: ${cloned.err || 'no output'} (if this is the captain drive mirror, run scripts/mirror-guard.sh ${cfg.remote})`,
      };
    }
  } else {
    const url = await gate(cfg, ['remote', 'get-url', 'origin']);
    if (url.code !== 0 || url.out !== cfg.remote) await gate(cfg, ['remote', 'set-url', 'origin', cfg.remote]);
  }

  // Every branch by name, not just whatever the remote's HEAD points at: a mirror
  // whose HEAD names a branch that no longer exists would otherwise clone nothing
  // and report a commit as absent that is right there.
  const fetched = await gate(cfg, ['fetch', '--prune', '--quiet', 'origin', '+refs/heads/*:refs/remotes/origin/*']);
  if (fetched.code !== 0) {
    // A sha that is not on any branch cannot be fetched by name until the objects
    // are there, so try the sha itself before calling it absent.
    await gate(cfg, ['fetch', '--quiet', 'origin', sha]);
  }

  const resolved = await gate(cfg, ['rev-parse', '--verify', '--quiet', `${sha}^{commit}`]);
  if (resolved.code !== 0 || !resolved.out) {
    return { ok: false, reason: `the commit ${short(sha)} is not in ${cfg.remote}; nothing was gated` };
  }
  const commit = resolved.out;

  // Everything the previous run left that git does not track goes, except the
  // installed packages: a stale dist/ from another branch would let the suite
  // assert against output this tree does not produce, which is the failure the
  // gate's own build step exists to prevent.
  // The installed packages and the Rust compiler's cache are the warm state, and
  // they stay. Everything else the previous run left goes: a stale dist/ would let
  // the suite assert against output this tree does not produce.
  await gate(cfg, ['clean', '-xffdq', '-e', 'node_modules', '-e', 'target']);
  const checkout = await gate(cfg, ['checkout', '--detach', '--force', '--quiet', commit]);
  if (checkout.code !== 0) {
    return { ok: false, reason: `the queue could not check out ${short(commit)}: ${checkout.err || 'no output'}` };
  }
  const head = await gate(cfg, ['rev-parse', 'HEAD']);
  if (head.out !== commit) {
    return { ok: false, reason: `the checkout is at ${short(head.out)} after asking for ${short(commit)}` };
  }
  return { ok: true, commit };
}

function pnpmStore(cfg) {
  // The path pnpm will actually use, asked rather than assumed: a field that always
  // reports zero because the queue guessed the wrong directory proves nothing. Asked
  // from the home directory, because the first call happens before the checkout
  // exists, and a failure is not remembered.
  if (cfg._storePath) return cfg._storePath;
  const result = spawnSync('pnpm', ['store', 'path'], { cwd: HOME, encoding: 'utf8' });
  if (result.status === 0) cfg._storePath = result.stdout.trim();
  return cfg._storePath || '';
}

function cacheState(cfg) {
  const p = paths(cfg);
  const size = (dir) => {
    try {
      const out = statSync(dir);
      if (!out.isDirectory()) return 0;
    } catch {
      return 0;
    }
    let total = 0;
    const walk = (dir) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile()) total += statSync(full).size;
      }
    };
    try {
      walk(dir);
    } catch {
      return total;
    }
    return total;
  };
  return {
    node_modules_bytes: size(join(p.tree, 'node_modules')),
    cargo_target_bytes: size(join(p.tree, 'target')),
    pnpm_store_bytes: size(pnpmStore(cfg)),
    pnpm_store: pnpmStore(cfg),
  };
}

// ---------------------------------------------------------------- the verdict

// The gate's own document is the evidence; this adds where and when it ran, and
// refuses to turn a missing document into anything but `incomplete`. That refusal
// is the whole point: the failure this queue would otherwise introduce is the
// false clean, where a gate that never finished reads as one that passed.
function composeVerdict(cfg, request, run) {
  const gateDoc = run.gateDoc;
  const base = {
    schema: SCHEMA,
    sha: request.sha,
    short: short(request.sha),
    branch: request.branch || '',
    requester: request.requester || '',
    note: request.note || '',
    verdict: 'incomplete',
    line: '',
    failed: [],
    not_run: [],
    checks: [],
    queue: {
      run_id: run.runId,
      started_at: run.startedAt,
      finished_at: nowIso(),
      seconds: run.seconds,
      log: run.log,
      state_dir: cfg.state,
      remote: cfg.remote,
      attempts: request.attempts,
      cache: run.cache,
    },
    host: { cpus: os.cpus().length, memory_gb: Math.round(os.totalmem() / 1024 ** 3), machine: os.hostname() },
  };

  if (!run.checkoutOk) {
    return { ...base, verdict: 'fail', line: `nothing was gated: ${run.reason}`, error: run.reason };
  }

  if (!gateDoc || gateDoc.complete !== true) {
    // Two ways to get here: the gate died, or it finished and could not write. Both
    // are the same answer — nobody knows whether the checks passed.
    return {
      ...base,
      verdict: 'fail',
      line: `incomplete: the gate on ${short(request.sha)} stopped before it wrote a verdict, so no check has a result`,
      error: run.timedOut
        ? `the gate was killed after ${run.seconds}s (ARNIKO_GATE_MAX_SECONDS)`
        : 'the gate did not write its verdict document',
      output_tail: run.outputTail,
    };
  }

  const reportedSha = String(gateDoc.sha || '');
  const describesRequest = reportedSha.startsWith(request.sha) || request.sha.startsWith(reportedSha);
  if (reportedSha && !describesRequest) {
    return {
      ...base,
      verdict: 'fail',
      line: `the gate reported on ${short(gateDoc.sha)}, not on ${short(request.sha)}; the verdict does not describe the commit that was asked for`,
      error: 'sha mismatch between the request and the gate document',
    };
  }

  const checks = Array.isArray(gateDoc.checks) ? gateDoc.checks : [];
  if (checks.length === 0) {
    return {
      ...base,
      verdict: 'fail',
      line: `incomplete: the gate on ${short(request.sha)} wrote a verdict with no checks in it, so nothing was proven`,
      error: 'empty check list in the gate document',
    };
  }

  const failed = checks.filter((c) => c.status === 'fail').map((c) => c.name);
  const notRun = checks.filter((c) => c.status === 'not_run');
  const verdict = failed.length > 0 ? 'fail' : notRun.length > 0 ? 'pass_with_skips' : 'pass';
  const line =
    verdict === 'fail'
      ? `failed: ${failed.join(', ')}`
      : verdict === 'pass_with_skips'
        ? `passed, but ${notRun.length} check(s) did not run: ${notRun.map((c) => c.name).join('; ')}`
        : 'every check ran and passed';

  return {
    ...base,
    verdict,
    line,
    failed,
    not_run: notRun.map((c) => ({ name: c.name, reason: c.note })),
    check_count: checks.length,
    checks,
    gate: {
      script: cfg.script,
      blob: run.scriptBlob,
      // `table` means the commit carried a gate older than --json, so the queue read
      // its summary table. The checks are the same ones; the per-check output is not.
      format: gateDoc.format || 'json',
      forge_state: gateDoc.forge?.state || 'unknown',
      toolchain: gateDoc.toolchain || '',
      started_at: gateDoc.started_at || run.startedAt,
    },
    totals: {
      passed: checks.filter((c) => c.status === 'pass').length,
      failed: failed.length,
      not_run: notRun.length,
      check_seconds: checks.reduce((sum, c) => sum + (c.seconds || 0), 0),
    },
  };
}

// A bare repository on the captain drive loses its refs/ directory whenever the sync
// drops empty directories, and git then says "does not appear to be a git
// repository". That message tells a reader nothing about what to do, so the queue
// checks the remote itself and names the repair.
function remoteProblem(cfg) {
  if (!existsSync(cfg.remote)) {
    return `${cfg.remote} is not there. Nothing can be gated until the mirror is reachable.`;
  }
  const probe = spawnSync('git', ['ls-remote', cfg.remote], { encoding: 'utf8' });
  if (probe.status === 0) return null;
  const first = (probe.stderr || '').trim().split('\n')[0] || 'no output';
  return [
    `${cfg.remote} does not answer git (${first}).`,
    'On the captain drive this is a bare repository that lost its refs/ directory to a sync.',
    `Repair it with: scripts/mirror-guard.sh ${cfg.remote}`,
  ].join(' ');
}

function verdictPath(cfg, sha) {
  return join(cfg.verdictDir, `${sha}.json`);
}

function publishVerdict(cfg, doc) {
  writeAtomic(verdictPath(cfg, doc.sha), `${JSON.stringify(doc, null, 2)}\n`);
  return verdictPath(cfg, doc.sha);
}

// ---------------------------------------------------------------- one gate run

// A commit older than the --json flag carries a gate that rejects it. The queue runs
// the gate from the commit it gates, which is what CI does with the workflow a pull
// request carries, so an older gate has to be usable rather than a failure.
//
// There is no reliable way to tell from the script's text: a gate can name a flag in
// an error message without having an argument arm for it. So the older gate is
// recognised by the only thing that is unambiguous, its refusal, and the queue runs
// it again asking for the summary table instead. Nothing has run at that point, so
// the second run is the whole gate rather than a repeat of part of it.
const REJECTS_JSON = /unknown argument --json/;

function seconds(text) {
  const match = String(text).match(/^(?:(\d+)m)?(?:(\d+)s)?$/);
  if (!match) return 0;
  return Number(match[1] || 0) * 60 + Number(match[2] || 0);
}

// The table's columns are separated by at least two spaces and the name holds single
// ones, which is what makes this parseable at all.
function parseSummaryTable(text) {
  const checks = [];
  for (const line of String(text).split('\n')) {
    const match = line.match(/^(.+?)\s{2,}(PASS|FAIL|SKIP)\s{2,}(\S+)\s{2,}(.*)$/);
    if (!match || match[1].trim() === 'CHECK' || /^-+$/.test(match[1].trim())) continue;
    const [, name, status, time, note] = match;
    checks.push({
      name: name.trim(),
      status: status === 'PASS' ? 'pass' : status === 'FAIL' ? 'fail' : 'not_run',
      seconds: seconds(time),
      note: note.trim(),
    });
  }
  return checks;
}

function runGate(cfg, request, logStream) {
  const p = paths(cfg);
  const jsonOut = join(cfg.state, `verdict-${request.sha}-${Date.now()}.json`);
  const reportOut = join(cfg.state, `report-${request.sha}-${Date.now()}.txt`);

  const env = {
    ...process.env,
    // The Rust compiler's cache and the calibration binaries are the queue's own, so
    // a run can be made cold on purpose. The pnpm store is not: pnpm reads store-dir
    // from .npmrc or --store-dir and ignores npm_config_store_dir, so the store is
    // the machine's and every run on this machine shares it.
    //
    // The cargo target directory stays inside the checkout, where the gate already
    // keeps it. `scripts/build-native.mjs` looks for the addon at
    // `<tree>/target/release` and does not read CARGO_TARGET_DIR, so pointing it
    // anywhere else makes the native step report that cargo produced nothing.
    CARGO_TARGET_DIR: join(p.tree, 'target'),
    ARNIKO_GATE_CACHE: p.scanners,
    CI: '1',
    FORCE_COLOR: '0',
  };

  const attempt = (args) =>
    new Promise((resolveRun) => {
      const startedAt = nowIso();
      const started = Date.now();
      const child = spawn('bash', [cfg.script, ...args], { cwd: p.tree, env });
      let tail = '';
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        child.kill('SIGTERM');
        setTimeout(() => child.kill('SIGKILL'), 15000);
      }, cfg.maxSeconds * 1000);

      const collect = (chunk) => {
        const text = chunk.toString();
        logStream.write(text);
        process.stdout.write(text);
        tail = `${tail}${text}`.slice(-8000);
      };
      child.stdout.on('data', collect);
      child.stderr.on('data', collect);
      child.on('close', (code) => {
        clearTimeout(timer);
        resolveRun({
          code,
          timedOut,
          startedAt,
          seconds: Math.round((Date.now() - started) / 1000),
          output: tail,
        });
      });
    });

  // --no-post always: the queue records the verdict and the gate has no flag for
  // posting one. A queue verdict therefore carries no forge status, which
  // docs/gate-queue.md states.
  return (async () => {
    let format = 'json';
    let result = await attempt(['--no-post', '--json', jsonOut]);
    if (result.code === 2 && REJECTS_JSON.test(result.output)) {
      format = 'table';
      logStream.write('== queue: this commit carries a gate older than --json; asking for its summary table\n');
      result = await attempt(['--no-post', '--report', reportOut]);
    }

    let doc = readJson(jsonOut);
    if (!doc && format === 'table') {
      let table = '';
      try {
        table = readFileSync(reportOut, 'utf8');
      } catch {
        table = '';
      }
      const checks = parseSummaryTable(table);
      if (checks.length > 0) {
        doc = {
          schema: 'arniko-gate-verdict/1',
          complete: true,
          format: 'table',
          sha: request.sha,
          checks,
          // Nothing in this gate's output says whether a status posted, and the queue
          // runs it with --no-post, so the honest answer is the same one the newer
          // gate gives.
          forge: { state: 'not_requested' },
          toolchain: '',
        };
      }
    }

    rmSync(jsonOut, { force: true });
    rmSync(reportOut, { force: true });

    return {
      ...result,
      gateDoc: doc,
      format,
      outputTail: result.code === 0 ? '' : result.output.split('\n').slice(-40).join('\n'),
      jsonWritten: doc !== null,
    };
  })();
}

async function processRequest(cfg, request) {
  const p = ensureDirs(cfg);
  const runId = `${request.sha.slice(0, 7)}-${new Date().toISOString().replace(/[:.]/g, '')}`;
  const logPath = join(p.logs, `${runId}.log`);
  const logStream = createWriteStream(logPath, { flags: 'a' });
  const log = (line) => {
    logStream.write(`== queue: ${line}\n`);
    process.stdout.write(`== queue: ${line}\n`);
  };
  const warmBefore = cacheState(cfg);

  log(`gating ${short(request.sha)}${request.branch ? ` on ${request.branch}` : ''} in ${p.tree}`);
  log(
    `warm state before this run: node_modules ${warmBefore.node_modules_bytes} bytes, ` +
      `cargo target ${warmBefore.cargo_target_bytes} bytes, pnpm store ${warmBefore.pnpm_store_bytes} bytes`,
  );

  const prepared = await prepareTree(cfg, request.sha, log);
  const scriptBlob = prepared.ok
    ? (await gate(cfg, ['rev-parse', `HEAD:${cfg.script}`])).out
    : '';

  let run = {
    runId,
    startedAt: nowIso(),
    seconds: 0,
    log: logPath,
    cache: { before: warmBefore },
    checkoutOk: prepared.ok,
    reason: prepared.reason,
    scriptBlob,
  };

  if (prepared.ok) {
    log(`the gate is ${cfg.script} at blob ${short(scriptBlob)}, read from the commit being gated`);
    const result = await runGate(cfg, request, logStream);
    run = { ...run, ...result, startedAt: result.startedAt, seconds: result.seconds };
    run.cache.after = cacheState(cfg);
    log(`the gate exited ${result.code} after ${result.seconds}s`);
  } else {
    log(prepared.reason);
  }

  const doc = composeVerdict(cfg, request, run);
  const written = publishVerdict(cfg, doc);
  logStream.end();

  appendFileSync(
    p.history,
    `${JSON.stringify({
      sha: doc.sha,
      verdict: doc.verdict,
      seconds: doc.queue.seconds,
      at: doc.queue.finished_at,
      run_id: runId,
      branch: doc.branch,
      requester: doc.requester,
    })}\n`,
  );

  const archive = join(doc.verdict === 'fail' ? p.failed : p.done, `${request.seq}-${request.sha}.json`);
  writeAtomic(archive, `${JSON.stringify({ ...request, verdict: doc.verdict, verdict_file: written }, null, 2)}\n`);
  rmSync(join(p.requests, request.file), { force: true });

  console.log(
    `\n== queue: ${doc.verdict.toUpperCase()} — ${doc.line}\n== queue: verdict written to ${written}\n`,
  );
  return doc;
}

// ---------------------------------------------------------------- the worker

function readLock(cfg) {
  const seen = inspectLock(cfg);
  if (!seen.present || seen.stale) return null;
  return seen.holder;
}

function inspectLock(cfg) {
  const file = paths(cfg).lock;
  let stat;
  let raw;
  try {
    stat = statSync(file);
    raw = readFileSync(file, 'utf8');
  } catch {
    return { present: false };
  }
  let body = null;
  try {
    body = JSON.parse(raw);
  } catch {
    body = null;
  }
  if (!body || typeof body.pid !== 'number') {
    // A body that does not parse is a file created and not yet filled. Since the
    // claim links a complete file into place, this can only be an older worker or a
    // writer that died between the two steps, so age decides.
    return { present: true, ino: stat.ino, holder: null, stale: (Date.now() - stat.mtimeMs) / 1000 > 5 };
  }
  let alive = false;
  try {
    process.kill(body.pid, 0);
    alive = true;
  } catch {
    alive = false;
  }
  // A pid is reusable and a machine restart renumbers everything, so a claim older
  // than any plausible gate is stale even when its pid answers.
  const age = (Date.now() - Date.parse(body.started_at || 0)) / 1000;
  return { present: true, ino: stat.ino, holder: body, stale: !alive || age > LOCK_STALE_SECONDS };
}

function acquireLock(cfg) {
  const file = paths(cfg).lock;
  const body = `${JSON.stringify({ pid: process.pid, started_at: nowIso(), host: os.hostname() })}\n`;
  // The claim is written complete to a file of its own and linked into place. link()
  // is atomic and fails on an existing name, so the body is never visible half
  // written, and two workers cannot both succeed.
  const candidate = `${file}.${process.pid}.${Date.now()}.claim`;
  writeFileSync(candidate, body);
  try {
    for (let attempt = 0; attempt < 4; attempt += 1) {
      try {
        linkSync(candidate, file);
        return { ok: true };
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
      }

      const seen = inspectLock(cfg);
      if (!seen.present) continue;
      if (!seen.stale) {
        return { ok: false, holder: seen.holder || { pid: 'unknown', started_at: 'unknown' } };
      }

      // Taking over a stale claim moves it aside first, then checks the file it moved
      // is the one judged stale. A worker that claimed in the meantime is put back
      // rather than deleted.
      const grave = `${file}.${process.pid}.${seen.ino}.stale`;
      try {
        renameSync(file, grave);
      } catch {
        continue;
      }
      if (statSync(grave).ino !== seen.ino) {
        try {
          linkSync(grave, file);
        } catch {
          // Somebody else already holds the name; leave theirs alone.
        }
      }
      rmSync(grave, { force: true });
    }
    return { ok: false, holder: { pid: 'unknown', started_at: 'unknown' } };
  } finally {
    rmSync(candidate, { force: true });
  }
}

function releaseLock(cfg) {
  const lock = readJson(paths(cfg).lock);
  if (lock && lock.pid === process.pid) rmSync(paths(cfg).lock, { force: true });
}

function pendingRequests(cfg) {
  const p = paths(cfg);
  if (!existsSync(p.requests)) return [];
  return readdirSync(p.requests)
    .filter((file) => file.endsWith('.json'))
    .sort()
    .map((file) => {
      const request = readJson(join(p.requests, file));
      return request ? { ...request, file } : null;
    })
    .filter(Boolean);
}

function publishQueueState(cfg, state) {
  // On the drive, and carrying the worker's identity: the lock is that machine's, so
  // a thread elsewhere can only learn that a gate is running from this file.
  writeAtomic(
    paths(cfg).queueState,
    `${JSON.stringify(
      // The worker block is only true while a gate is running. Left in place after it
      // exits, it tells a reader on another machine that work is in hand when none is.
      { ...state, worker: state.running ? { pid: process.pid, host: os.hostname() } : null, updated_at: nowIso() },
      null,
      2,
    )}\n`,
  );
}

async function work(cfg, options) {
  const lock = acquireLock(cfg);
  if (!lock.ok) {
    console.log(
      `a gate is already running here (pid ${lock.holder.pid}, started ${lock.holder.started_at}). ` +
        'One machine gates everything, one commit at a time: submit and wait instead of running a second.',
    );
    return { code: 3, results: [] };
  }

  const results = [];
  let idleSince = null;
  try {
    for (;;) {
      const queue = pendingRequests(cfg);
      if (queue.length === 0) {
        publishQueueState(cfg, { running: null, pending: [] });
        if (!options.serve) break;
        if (idleSince === null) idleSince = Date.now();
        if (Date.now() - idleSince >= options.idleExit * 1000) {
          console.log(`the queue has been empty for ${options.idleExit}s; this worker stops here. Run it again to pick up new work.`);
          break;
        }
        await new Promise((r) => setTimeout(r, 2000));
        continue;
      }
      idleSince = null;
      const request = queue[0];
      request.attempts = (request.attempts || 0) + 1;
      writeAtomic(join(paths(cfg).requests, request.file), `${JSON.stringify(request, null, 2)}\n`);
      publishQueueState(cfg, {
        running: { sha: request.sha, branch: request.branch || '', started_at: nowIso(), attempts: request.attempts },
        pending: queue.slice(1).map((r) => r.sha),
      });
      const doc = await processRequest(cfg, request);
      results.push(doc);
      if (options.once) break;
    }
  } finally {
    publishQueueState(cfg, { running: null, pending: pendingRequests(cfg).map((r) => r.sha) });
    releaseLock(cfg);
  }

  return { code: results.some((d) => d.verdict === 'fail') ? 1 : 0, results };
}

// ---------------------------------------------------------------- commands

function enqueue(cfg, flags) {
  const sha = String(flags.sha || '').toLowerCase();
  if (!validSha(sha)) {
    console.error('enqueue needs --sha <commit>; a branch name is not a commit, and the queue gates commits.');
    return 2;
  }
  ensureDirs(cfg);
  const broken = remoteProblem(cfg);
  if (broken) {
    console.error(`enqueue: ${broken}`);
    return 1;
  }
  const existing = readJson(verdictPath(cfg, sha));
  if (existing && flags.force) {
    // A re-run overwrites the verdict at the end. Until then the old file would
    // answer a wait with a result about a tree that is no longer being gated.
    rmSync(verdictPath(cfg, sha), { force: true });
  }
  if (existing && !flags.force) {
    console.log(`already gated: ${existing.verdict} — ${existing.line}`);
    console.log(`verdict: ${verdictPath(cfg, sha)}`);
    return 0;
  }
  const waiting = pendingRequests(cfg);
  const position = waiting.findIndex((r) => r.sha === sha);
  if (position !== -1 && !flags.force) {
    console.log(`already queued at position ${position + 1}`);
    console.log(`verdict: ${verdictPath(cfg, sha)}`);
    return 0;
  }
  const seq = `${Date.now()}-${createHash('sha1').update(`${sha}:${process.pid}:${Math.random()}`).digest('hex').slice(0, 6)}`;
  const request = {
    schema: REQUEST_SCHEMA,
    sha,
    branch: flags.branch ? String(flags.branch) : '',
    requester: flags.requester ? String(flags.requester) : '',
    note: flags.note ? String(flags.note) : '',
    queued_at: nowIso(),
    attempts: 0,
    seq,
  };
  writeAtomic(join(paths(cfg).requests, `${seq}-${sha}.json`), `${JSON.stringify(request, null, 2)}\n`);
  console.log(`queued ${short(sha)}${request.branch ? ` (${request.branch})` : ''} at ${request.seq}`);
  console.log(`verdict: ${verdictPath(cfg, sha)}`);
  console.log(`this thread can wait without holding a machine: gate-queue wait --sha ${sha}`);
  console.log('the gate machine runs: gate-queue run --drain  (or --serve to keep working as requests arrive)');
  return 0;
}

function wait(cfg, flags) {
  const sha = String(flags.sha || '').toLowerCase();
  if (!validSha(sha)) {
    console.error('wait needs --sha <commit>');
    return 2;
  }
  const timeout = Number(flags.timeout || 3600);
  const interval = Number(flags.interval || 10);
  const deadline = Date.now() + timeout * 1000;
  const file = verdictPath(cfg, sha);
  for (;;) {
    const doc = readJson(file);
    if (doc && doc.verdict) {
      console.log(`${doc.verdict}: ${doc.line}`);
      for (const check of doc.checks || []) {
        console.log(`  ${check.status.padEnd(8)} ${check.name}`);
        if (check.status === 'fail' && check.output) {
          for (const line of String(check.output).split('\n').slice(-15)) console.log(`      ${line}`);
        }
      }
      if (doc.not_run?.length) {
        console.log(`\nnot run:`);
        for (const item of doc.not_run) console.log(`  ${item.name}: ${item.reason}`);
      }
      console.log(`\nverdict file: ${file}`);
      if (doc.verdict === 'fail') return 1;
      // --strict is for a caller that will not act on a run where a check did not
      // execute. Exit 0 otherwise, because the gate itself merges on a pass with
      // named skips.
      if (flags.strict && doc.verdict !== 'pass') return 3;
      return 0;
    }
    if (Date.now() >= deadline) {
      console.error(`no verdict for ${short(sha)} after ${timeout}s; the file is ${file}`);
      return 2;
    }
    // A thread waiting on the file holds nothing: it is a read of the drive every
    // few seconds, and it can stop whenever it likes without the gate noticing.
    const until = new Date(Date.now() + interval * 1000).toISOString();
    console.error(`waiting for ${short(sha)}; next check at ${until}`);
    const stop = Date.now() + interval * 1000;
    while (Date.now() < stop) {
      // Sleep in one place so the loop above stays readable.
      spawnSyncSleep(1000);
    }
  }
}

function spawnSyncSleep(ms) {
  const shared = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(shared, 0, 0, ms);
}

function listVerdicts(cfg) {
  if (!existsSync(cfg.verdictDir)) return [];
  return readdirSync(cfg.verdictDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.json') && entry.name !== 'queue.json')
    .map((entry) => entry.name)
    .map((file) => readJson(join(cfg.verdictDir, file)))
    .filter(Boolean)
    .sort((a, b) => String(b.queue?.finished_at || '').localeCompare(String(a.queue?.finished_at || '')));
}

function status(cfg, flags) {
  ensureDirs(cfg);
  const verdicts = listVerdicts(cfg);
  const queue = readJson(paths(cfg).queueState);
  const lock = readLock(cfg);
  const pending = pendingRequests(cfg);
  // Fresh state that names no worker is a worker that finished, not one that is quiet.
  const published = Boolean(queue?.worker) && Date.now() - Date.parse(queue?.updated_at || 0) < 120_000;
  const document = {
    schema: 'arniko-gate-queue-status/1',
    at: nowIso(),
    // The lock is the gate machine's, so a worker is only visible elsewhere through
    // the state the worker publishes. Two minutes without an update is a worker that
    // stopped rather than one that is quiet.
    worker: lock
      ? { pid: lock.pid, started_at: lock.started_at, alive: true, seen: 'local lock' }
      : published
        ? { pid: queue.worker.pid, host: queue.worker.host, alive: true, seen: 'published state' }
        : { alive: false },
    running: queue?.running || null,
    pending: pending.map((r) => ({ sha: r.sha, branch: r.branch, requester: r.requester, queued_at: r.queued_at })),
    verdicts: verdicts.map((v) => ({
      sha: v.sha,
      short: v.short,
      branch: v.branch,
      verdict: v.verdict,
      line: v.line,
      seconds: v.queue?.seconds,
      finished_at: v.queue?.finished_at,
    })),
  };
  if (flags.json) {
    console.log(JSON.stringify(document, null, 2));
    return 0;
  }
  console.log(
    document.worker.alive
      ? `worker: pid ${document.worker.pid}${document.worker.host ? ` on ${document.worker.host}` : ''}`
      : 'worker: none running — the gate machine runs `gate-queue run --drain`',
  );
  if (document.running) console.log(`running: ${short(document.running.sha)} ${document.running.branch} since ${document.running.started_at}`);
  console.log(`pending: ${pending.length === 0 ? 'nothing' : pending.map((r) => short(r.sha)).join(', ')}`);
  console.log(`\n${'SHA'.padEnd(9)}${'VERDICT'.padEnd(17)}${'TIME'.padEnd(8)}BRANCH`);
  for (const v of document.verdicts) {
    console.log(`${String(v.short).padEnd(9)}${String(v.verdict).padEnd(17)}${String(`${v.seconds}s`).padEnd(8)}${v.branch || ''}`);
  }
  if (document.verdicts.length === 0) console.log('no verdicts yet');
  return 0;
}

function show(cfg, flags) {
  const sha = String(flags.sha || '').toLowerCase();
  const doc = readJson(verdictPath(cfg, sha));
  if (!doc) {
    console.error(`no verdict for ${sha || '(nothing named)'} at ${verdictPath(cfg, sha)}`);
    return 1;
  }
  console.log(JSON.stringify(doc, null, 2));
  return 0;
}

function cancel(cfg, flags) {
  const sha = String(flags.sha || '').toLowerCase();
  const request = pendingRequests(cfg).find((r) => r.sha === sha);
  if (!request) {
    console.error(`no queued request for ${sha}`);
    return 1;
  }
  rmSync(join(paths(cfg).requests, request.file), { force: true });
  console.log(`dropped the queued request for ${short(sha)}; it has no verdict`);
  return 0;
}

// ---------------------------------------------------------------- entry

// The commands are exported and the dispatch below runs only when this file is the
// program. That is what lets a test drive one worker's lock against another's in the
// same millisecond, which is the only way to see whether the claim is atomic.
export { acquireLock, releaseLock, pendingRequests, config, paths, composeVerdict };

const invokedDirectly =
  Boolean(process.argv[1]) && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
if (!invokedDirectly) {
  // Imported for its functions, not run as a program.
} else {
const [, , command, ...argv] = process.argv;
const { flags } = parseFlags(argv);

if (!command || command === '-h' || command === '--help' || command === 'help') usage(command ? 0 : 2);
const cfg = config(flags);
ensureDirs(cfg);

switch (command) {
  case 'enqueue':
    process.exit(enqueue(cfg, flags));
  case 'run': {
    const options = {
      serve: Boolean(flags.serve),
      once: Boolean(flags.once),
      idleExit: Number(flags['idle-exit'] || 900),
    };
    if (flags.drain) options.serve = false;
    const { code } = await work(cfg, options);
    process.exit(code);
  }
  case 'wait':
    process.exit(wait(cfg, flags));
  case 'status':
    process.exit(status(cfg, flags));
  case 'show':
    process.exit(show(cfg, flags));
  case 'cancel':
    process.exit(cancel(cfg, flags));
  default:
    console.error(`gate-queue: unknown command ${command}`);
    usage(2);
}
}
