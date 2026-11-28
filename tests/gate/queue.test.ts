/**
 * The gate queue as a process.
 *
 * One machine runs the gate; every thread reads a verdict file. The contract is
 * therefore two things a pipeline acts on — the exit code and the verdict document
 * — and both are checked here by running the CLI rather than by importing it.
 *
 * The failure this file exists to catch is the false clean: a gate that never
 * finished, a document that never arrived, or a document that describes a different
 * commit, each reading as a pass. Every one of those cases has a test that fails if
 * the queue is changed to treat an absent result as a good one.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const QUEUE = join(import.meta.dirname, '../../scripts/gate-queue.mjs');

let root: string;
let remote: string;
let drive: string;
let state: string;
let stubLog: string;
let head: string;

function git(args: string[], cwd: string) {
  const result = spawnSync('git', args, { cwd, encoding: 'utf8' });
  if (result.status !== 0) throw new Error(`git ${args.join(' ')} failed: ${result.stderr}`);
  return result.stdout.trim();
}

function queue(args: string[], env: Record<string, string> = {}) {
  return spawnSync('node', [QUEUE, ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      ARNIKO_GATE_REMOTE: remote,
      ARNIKO_GATE_DRIVE: drive,
      ARNIKO_GATE_QUEUE_DIR: state,
      STUB_LOG: stubLog,
      ...env,
    },
  });
}

function verdictFor(sha: string) {
  const file = join(drive, 'handoffs/gate-queue', `${sha}.json`);
  if (!existsSync(file)) return null;
  return JSON.parse(readFileSync(file, 'utf8'));
}

const STUB = `#!/usr/bin/env bash
set -u
mode="\${STUB_MODE:-pass}"
json=""
prev=""
for a in "$@"; do
  [ "\${a}" = "--json" ] && : # the path arrives as the argument after the flag
  if [ "\${prev}" = "--json" ]; then json="\${a}"; fi
  prev="\${a}"
done
sha="$(git rev-parse HEAD)"
echo "start $(date +%s%N) \${sha}" >>"\${STUB_LOG}"
echo "cargo_target=\${CARGO_TARGET_DIR:-unset}" >>"\${STUB_LOG}"
echo "checkout=\$(pwd)" >>"\${STUB_LOG}"
sleep "\${STUB_SLEEP:-0}"
echo "end $(date +%s%N) \${sha}" >>"\${STUB_LOG}"
case "\${mode}" in
  silent) exit 0 ;;
  empty)
    printf '{"schema":"arniko-gate-verdict/1","complete":true,"sha":"%s","verdict":"pass","checks":[]}\\n' "\${sha}" >"\${json}"
    ;;
  incomplete)
    printf '{"schema":"arniko-gate-verdict/1","sha":"%s"}\\n' "\${sha}" >"\${json}"
    ;;
  wrongsha)
    printf '{"schema":"arniko-gate-verdict/1","complete":true,"sha":"deadbeef00000000000000000000000000000000","verdict":"pass","checks":[{"name":"lint","status":"pass","seconds":1,"note":""}]}\\n' >"\${json}"
    ;;
  fail)
    printf '{"schema":"arniko-gate-verdict/1","complete":true,"sha":"%s","verdict":"fail","checks":[{"name":"lint","status":"pass","seconds":1,"note":""},{"name":"test suite","status":"fail","seconds":2,"note":"2 tests failed"}],"forge":{"posted":false}}\\n' "\${sha}" >"\${json}"
    ;;
  skip)
    printf '{"schema":"arniko-gate-verdict/1","complete":true,"sha":"%s","verdict":"pass_with_skips","checks":[{"name":"lint","status":"pass","seconds":1,"note":""},{"name":"testbed e2e","status":"not_run","seconds":0,"note":"not requested: --testbed"}],"forge":{"posted":false}}\\n' "\${sha}" >"\${json}"
    ;;
  *)
    printf '{"schema":"arniko-gate-verdict/1","complete":true,"sha":"%s","verdict":"pass","checks":[{"name":"lint","status":"pass","seconds":1,"note":""},{"name":"test suite","status":"pass","seconds":2,"note":""}],"forge":{"posted":false}}\\n' "\${sha}" >"\${json}"
    ;;
esac
exit 0
`;


const LEGACY = `#!/usr/bin/env bash
set -u
report=""
prev=""
for a in "$@"; do
  if [ "\${prev}" = "--report" ]; then report="\${a}"; fi
  prev="\${a}"
  case "\${a}" in
    --json) echo "local-gate: unknown argument --json" >&2; exit 2 ;;
  esac
done
echo "start $(date +%s%N) $(git rev-parse HEAD)" >>"\${STUB_LOG}"
{
  printf '== Summary\n\n'
  printf '%-40s  %-6s  %7s  %s\n' CHECK STATUS TIME NOTE
  printf '%-40s  %-6s  %7s  %s\n' ---- ------ ------- ----
  printf '%-40s  %-6s  %7s  %s\n' "install (pnpm install --frozen-lockfile)" PASS 9s "the lockfile must match package.json"
  printf '%-40s  %-6s  %7s  %s\n' "lint (pnpm lint)" PASS 1s biome
  printf '%-40s  %-6s  %7s  %s\n' "testbed e2e (./scripts/e2e.sh)" SKIP - "not requested: --testbed"
  printf '\n13 checks: 2 passed, 0 failed, 1 skipped, 10s total\n'
} >"\${report}"
exit 0
`;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'gate-queue-test-'));
  remote = join(root, 'remote.git');
  drive = join(root, 'drive');
  state = join(root, 'state');
  stubLog = join(root, 'stub.log');
  mkdirSync(join(drive, 'handoffs'), { recursive: true });
  writeFileSync(stubLog, '');

  git(['init', '--quiet', '--bare', remote], root);
  const seed = join(root, 'seed');
  git(['clone', '--quiet', remote, seed], root);
  mkdirSync(join(seed, 'scripts'), { recursive: true });
  writeFileSync(join(seed, 'scripts/local-gate.sh'), STUB);
  writeFileSync(join(seed, 'README.md'), 'seed\n');
  git(['add', '-A'], seed);
  git(['-c', 'user.email=t@example.com', '-c', 'user.name=t', 'commit', '--quiet', '-m', 'first'], seed);
  writeFileSync(join(seed, 'README.md'), 'second\n');
  git(['add', '-A'], seed);
  git(['-c', 'user.email=t@example.com', '-c', 'user.name=t', 'commit', '--quiet', '-m', 'second'], seed);
  git(['push', '--quiet', 'origin', 'HEAD:main'], seed);
  head = git(['rev-parse', 'HEAD'], seed);
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('a verdict from the gate', () => {
  it('records a pass, and says every check ran', () => {
    const queued = queue(['enqueue', '--sha', head, '--branch', 'main', '--requester', 'ARNI-99'], {
      STUB_MODE: 'pass',
    });
    expect(queued.status).toBe(0);
    expect(queued.stdout).toContain(`handoffs/gate-queue/${head}.json`);

    const run = queue(['run', '--drain'], { STUB_MODE: 'pass' });
    expect(run.status).toBe(0);

    const verdict = verdictFor(head);
    expect(verdict.verdict).toBe('pass');
    expect(verdict.checks.map((c: { status: string }) => c.status)).toEqual(['pass', 'pass']);
    expect(verdict.branch).toBe('main');
    expect(verdict.requester).toBe('ARNI-99');
    expect(verdict.not_run).toEqual([]);
  });

  it('names the checks that failed and carries their output', () => {
    queue(['enqueue', '--sha', head]);
    const run = queue(['run', '--drain'], { STUB_MODE: 'fail' });
    // A failing gate is the queue's business, not an error in the queue itself.
    expect(run.status).toBe(1);

    const verdict = verdictFor(head);
    expect(verdict.verdict).toBe('fail');
    expect(verdict.failed).toEqual(['test suite']);
    expect(verdict.line).toContain('test suite');
  });
});

describe('a check that did not run is not a pass', () => {
  it('reports a skipped check as not_run with its reason, and names it in the line', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'skip' });

    const verdict = verdictFor(head);
    expect(verdict.verdict).toBe('pass_with_skips');
    expect(verdict.not_run).toEqual([{ name: 'testbed e2e', reason: 'not requested: --testbed' }]);
    expect(verdict.line).toContain('testbed e2e');
    expect(verdict.checks.find((c: { name: string }) => c.name === 'testbed e2e').status).toBe('not_run');
  });

  it('refuses to call a gate that wrote nothing a pass', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'silent' });

    const verdict = verdictFor(head);
    expect(verdict.verdict).toBe('fail');
    expect(verdict.line).toContain('incomplete');
    expect(verdict.checks).toEqual([]);
  });

  it('refuses a document that stops before the summary', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'incomplete' });

    const verdict = verdictFor(head);
    expect(verdict.verdict).toBe('fail');
    // Both refusals print "incomplete", so the error names which one fired. Without
    // this, deleting the completeness guard leaves this test green.
    expect(verdict.error).toBe('the gate did not write its verdict document');
  });

  it('refuses a document with no checks in it', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'empty' });

    const verdict = verdictFor(head);
    expect(verdict.verdict).toBe('fail');
    expect(verdict.error).toBe('empty check list in the gate document');
  });

  it('refuses a verdict that describes a different commit', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'wrongsha' });

    const verdict = verdictFor(head);
    expect(verdict.verdict).toBe('fail');
    expect(verdict.line).toContain('not on');
  });
});

describe('what the queue will gate', () => {
  it('fails a commit the remote does not have, and says nothing was gated', () => {
    const absent = '0'.repeat(40);
    queue(['enqueue', '--sha', absent]);
    queue(['run', '--drain']);

    const verdict = verdictFor(absent);
    expect(verdict.verdict).toBe('fail');
    expect(verdict.line).toContain('nothing was gated');
    expect(readFileSync(stubLog, 'utf8')).toBe('');
  });

  it('runs one gate at a time, in the order the requests arrived', () => {
    queue(['enqueue', '--sha', head, '--note', 'first']);
    queue(['enqueue', '--sha', head, '--force', '--note', 'second']);
    queue(['run', '--drain'], { STUB_MODE: 'pass', STUB_SLEEP: '1' });

    const events = readFileSync(stubLog, 'utf8')
      .trim()
      .split('\n')
      .map((line) => line.split(' ')[0])
      .filter((kind) => kind === 'start' || kind === 'end');
    // start/end/start/end: no two gates overlapped.
    expect(events).toEqual(['start', 'end', 'start', 'end']);
  });

  it('gates the commit it was handed, not the branch tip', async () => {
    const first = head;
    const seed = join(root, 'seed');
    writeFileSync(join(seed, 'README.md'), 'third\n');
    git(['add', '-A'], seed);
    git(['-c', 'user.email=t@example.com', '-c', 'user.name=t', 'commit', '--quiet', '-m', 'third'], seed);
    git(['push', '--quiet', 'origin', 'HEAD:main'], seed);

    queue(['enqueue', '--sha', first]);
    queue(['run', '--drain'], { STUB_MODE: 'pass' });

    expect(readFileSync(stubLog, 'utf8')).toContain(` ${first}`);
    expect(verdictFor(first).sha).toBe(first);
  });

  it('leaves the cargo target directory where the native build looks for it', () => {
    // scripts/build-native.mjs reads `<tree>/target/release` and ignores
    // CARGO_TARGET_DIR. A queue that redirects cargo to its own cache makes the
    // native step report that cargo produced nothing, so the warm cache has to sit
    // in the checkout rather than beside it.
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'pass' });

    const log = readFileSync(stubLog, 'utf8');
    const checkout = log.match(/checkout=(.+)/)?.[1]?.trim();
    const target = log.match(/cargo_target=(.+)/)?.[1]?.trim();
    expect(checkout).toBeTruthy();
    expect(target).toBe(join(checkout!, 'target'));
  });

  it('keeps node_modules and the cargo target across runs, and drops everything else', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'pass' });

    const checkout = readFileSync(stubLog, 'utf8').match(/checkout=(.+)/)?.[1]?.trim()!;
    mkdirSync(join(checkout, 'node_modules'), { recursive: true });
    mkdirSync(join(checkout, 'target'), { recursive: true });
    mkdirSync(join(checkout, 'dist'), { recursive: true });
    writeFileSync(join(checkout, 'node_modules/keep'), 'x');
    writeFileSync(join(checkout, 'target/keep'), 'x');
    writeFileSync(join(checkout, 'dist/stale'), 'x');

    queue(['enqueue', '--sha', head, '--force']);
    queue(['run', '--drain'], { STUB_MODE: 'pass' });

    expect(existsSync(join(checkout, 'node_modules/keep'))).toBe(true);
    expect(existsSync(join(checkout, 'target/keep'))).toBe(true);
    expect(existsSync(join(checkout, 'dist/stale'))).toBe(false);
  });

  it('takes a request from a thread that has no state directory of its own', () => {
    // Submitting and gating happen on different machines: the request travels on the
    // drive, the checkout and the caches stay on the gate machine. A thread that
    // could only submit to its own disk could not use the queue at all.
    const elsewhere = queue(['enqueue', '--sha', head], { ARNIKO_GATE_QUEUE_DIR: join(root, 'other-machine') });
    expect(elsewhere.status).toBe(0);
    expect(existsSync(join(drive, 'handoffs/gate-queue/requests'))).toBe(true);

    const run = queue(['run', '--drain'], { STUB_MODE: 'pass' });
    expect(run.status).toBe(0);
    expect(verdictFor(head)?.verdict).toBe('pass');
  });

  it('drops the previous verdict when a commit is submitted again', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'pass' });
    expect(verdictFor(head)?.verdict).toBe('pass');

    // A re-run must not leave the old pass answering a wait while the new gate runs.
    queue(['enqueue', '--sha', head, '--force']);
    expect(verdictFor(head)).toBeNull();
  });

  it('queues one request when the same commit is submitted twice', () => {
    queue(['enqueue', '--sha', head]);
    const second = queue(['enqueue', '--sha', head]);
    expect(second.stdout).toContain('already queued');

    const status = JSON.parse(queue(['status', '--json']).stdout);
    expect(status.pending).toHaveLength(1);
  });
});

describe('one gate at a time', () => {
  // The race is between two processes claiming the lock, and it closes in under a
  // millisecond. Spawning the CLI and hoping the startup jitter collapses is not a
  // test: it passed against the racy version. So the children stand at a barrier
  // inside node, all of them, and only then claim.
  it('lets exactly one of eight simultaneous claims through', async () => {
    const worker = join(root, 'claim.mjs');
    writeFileSync(
      worker,
      `import { mkdirSync } from 'node:fs';
import { acquireLock, config, paths } from '${QUEUE}';
const cfg = config({ state: process.env.ARNIKO_GATE_QUEUE_DIR, drive: process.env.ARNIKO_GATE_DRIVE });
mkdirSync(paths(cfg).tree, { recursive: true });
while (Date.now() < Number(process.env.START_AT)) { /* barrier */ }
const claim = acquireLock(cfg);
process.stdout.write(claim.ok ? 'won' : 'lost');
// Hold the claim like a worker holding it for a gate. Exiting at once makes the
// winner's pid dead, and the next child is then right to take the lock over.
if (claim.ok) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000);
`,
    );

    const { spawn } = await import('node:child_process');
    // Three rounds: the scheduler decides which process reaches the file first, so one
    // round can miss the race the implementation has.
    for (let round = 0; round < 3; round += 1) {
      const stateDir = join(root, `round-${round}`);
      const startAt = Date.now() + 1200;
      const claims = Array.from({ length: 8 }, () =>
        new Promise<string>((resolve) => {
          const child = spawn('node', [worker], {
            env: { ...process.env, ARNIKO_GATE_QUEUE_DIR: stateDir, ARNIKO_GATE_DRIVE: drive, START_AT: String(startAt) },
          });
          let out = '';
          child.stdout.on('data', (chunk) => {
            out += chunk;
          });
          child.on('close', () => resolve(out.trim()));
        }),
      );
      const results = await Promise.all(claims);

      expect(results.filter((r) => r === 'won')).toHaveLength(1);
      expect(results.filter((r) => r === 'lost')).toHaveLength(7);
    }
  });

  it('turns the other workers away at the CLI, with exit 3', async () => {
    queue(['enqueue', '--sha', head]);
    const { spawn } = await import('node:child_process');
    const runs = Array.from({ length: 4 }, () =>
      new Promise<number>((resolve) => {
        const child = spawn('node', [QUEUE, 'run', '--drain'], {
          env: {
            ...process.env,
            ARNIKO_GATE_REMOTE: remote,
            ARNIKO_GATE_DRIVE: drive,
            ARNIKO_GATE_QUEUE_DIR: state,
            STUB_LOG: stubLog,
            STUB_MODE: 'pass',
            STUB_SLEEP: '1',
          },
        });
        child.on('close', (code) => resolve(code ?? -1));
      }),
    );
    const codes = await Promise.all(runs);

    const starts = readFileSync(stubLog, 'utf8').split('\n').filter((line) => line.startsWith('start'));
    expect(starts).toHaveLength(1);
    expect(codes.filter((code) => code === 0)).toHaveLength(1);
    expect(codes.filter((code) => code === 3)).toHaveLength(3);
  });
});

describe('a commit whose gate predates --json', () => {
  it('reads the summary table and says the gate was older', () => {
    // Every branch cut before the flag existed carries such a gate. The queue runs the
    // gate from the commit it gates, so refusing the flag cannot be a dead end: the
    // verdict comes from the table, and says which gate produced it.
    const seed = join(root, 'seed');
    writeFileSync(join(seed, 'scripts/local-gate.sh'), LEGACY);
    git(['add', '-A'], seed);
    git(['-c', 'user.email=t@example.com', '-c', 'user.name=t', 'commit', '--quiet', '-m', 'older gate'], seed);
    git(['push', '--quiet', 'origin', 'HEAD:main'], seed);
    const older = git(['rev-parse', 'HEAD'], seed);

    queue(['enqueue', '--sha', older]);
    const run = queue(['run', '--drain'], { STUB_MODE: 'pass' });
    expect(run.status).toBe(0);

    const verdict = verdictFor(older);
    expect(verdict.verdict).toBe('pass_with_skips');
    expect(verdict.gate.format).toBe('table');
    expect(verdict.checks.map((c: { name: string }) => c.name)).toEqual([
      'install (pnpm install --frozen-lockfile)',
      'lint (pnpm lint)',
      'testbed e2e (./scripts/e2e.sh)',
    ]);
    expect(verdict.not_run).toEqual([{ name: 'testbed e2e (./scripts/e2e.sh)', reason: 'not requested: --testbed' }]);
  });
});

describe('a mirror the drive sync damaged', () => {
  it('refuses with the repair command, and accepts once the repair runs', () => {
    // This is what the drive does: it drops empty directories, and a bare repository
    // without refs/ stops being a repository to git. The branch is only safe once its
    // refs are packed, so they are packed here before the directory goes.
    const packed = spawnSync('git', ['--git-dir', remote, 'pack-refs', '--all'], { encoding: 'utf8' });
    expect(packed.status).toBe(0);
    rmSync(join(remote, 'refs'), { recursive: true, force: true });

    const refused = queue(['enqueue', '--sha', head]);
    expect(refused.status).toBe(1);
    expect(refused.stderr).toContain('mirror-guard.sh');

    // The message names a script, so the script has to be the fix.
    const guard = spawnSync('bash', [join(import.meta.dirname, '../../scripts/mirror-guard.sh'), remote], {
      encoding: 'utf8',
    });
    expect(guard.status).toBe(0);

    const accepted = queue(['enqueue', '--sha', head]);
    expect(accepted.status).toBe(0);

    const run = queue(['run', '--drain'], { STUB_MODE: 'pass' });
    expect(run.status).toBe(0);
    expect(verdictFor(head)?.verdict).toBe('pass');
  });

  it('names a missing mirror instead of passing the git error through', () => {
    const refused = queue(['enqueue', '--sha', head], { ARNIKO_GATE_REMOTE: join(root, 'absent.git') });
    expect(refused.status).toBe(1);
    expect(refused.stderr).toContain('is not there');
  });
});

describe('a worker that dies', () => {
  it('leaves the request queued, with its attempt counted', async () => {
    queue(['enqueue', '--sha', head]);
    const { spawn } = await import('node:child_process');
    const child = spawn('node', [QUEUE, 'run', '--once'], {
      env: {
        ...process.env,
        ARNIKO_GATE_REMOTE: remote,
        ARNIKO_GATE_DRIVE: drive,
        ARNIKO_GATE_QUEUE_DIR: state,
        STUB_LOG: stubLog,
        STUB_MODE: 'pass',
        STUB_SLEEP: '30',
      },
    });

    const requests = join(drive, 'handoffs/gate-queue/requests');
    const deadline = Date.now() + 20000;
    while (Date.now() < deadline && !readFileSync(stubLog, 'utf8').includes('start')) {
      await new Promise((r) => setTimeout(r, 50));
    }
    child.kill('SIGKILL');
    await new Promise((r) => child.on('close', r));

    const stuck = readdirSync(requests).filter((file) => file.endsWith('.json'));
    expect(stuck).toHaveLength(1);
    const [stuckFile] = stuck;
    expect(stuckFile).toBeDefined();
    expect(JSON.parse(readFileSync(join(requests, stuckFile!), 'utf8')).attempts).toBe(1);

    // The lock outlives the worker that took it, so the next run has to see a dead
    // pid, take it over, and gate the request that survived.
    const resumed = queue(['run', '--drain'], { STUB_MODE: 'pass' });
    expect(resumed.status).toBe(0);
    expect(verdictFor(head)?.verdict).toBe('pass');

    const archived = readdirSync(join(drive, 'handoffs/gate-queue/done')).filter((f) => f.endsWith('.json'));
    expect(archived).toHaveLength(1);
    expect(JSON.parse(readFileSync(join(drive, 'handoffs/gate-queue/done', archived[0]!), 'utf8')).attempts).toBe(2);
  });
});

describe('waiting on a verdict without holding a machine', () => {
  it('returns the verdict once the file lands, and 0 on a pass', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'pass' });

    const waited = queue(['wait', '--sha', head, '--timeout', '5']);
    expect(waited.status).toBe(0);
    expect(waited.stdout).toContain('pass');
  });

  it('exits 3 for a partial run when the caller asks for strictness', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'skip' });

    expect(queue(['wait', '--sha', head, '--timeout', '5']).status).toBe(0);
    expect(queue(['wait', '--sha', head, '--timeout', '5', '--strict']).status).toBe(3);
  });

  it('reports a worker running on another machine from the published state', () => {
    const published = join(drive, 'handoffs/gate-queue/queue.json');
    mkdirSync(join(drive, 'handoffs/gate-queue'), { recursive: true });
    writeFileSync(
      published,
      JSON.stringify({
        running: { sha: head, started_at: new Date().toISOString() },
        pending: [],
        worker: { pid: 4242, host: 'gate-machine' },
        updated_at: new Date().toISOString(),
      }),
    );

    const status = JSON.parse(queue(['status', '--json']).stdout);
    expect(status.worker.alive).toBe(true);
    expect(status.worker.host).toBe('gate-machine');
    expect(status.running.sha).toBe(head);

    // Once the gate is done the worker is not running, and the published state says
    // so rather than leaving the last pid behind for two minutes.
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'pass' });
    const after = JSON.parse(readFileSync(join(drive, 'handoffs/gate-queue/queue.json'), 'utf8'));
    expect(after.worker).toBeNull();
    expect(JSON.parse(queue(['status', '--json'], { ARNIKO_GATE_QUEUE_DIR: join(root, 'elsewhere') }).stdout).worker.alive).toBe(false);
  });

  it('exits 1 on a failure and 2 when no verdict arrives', () => {
    queue(['enqueue', '--sha', head]);
    queue(['run', '--drain'], { STUB_MODE: 'fail' });
    expect(queue(['wait', '--sha', head, '--timeout', '5']).status).toBe(1);

    expect(queue(['wait', '--sha', '1'.repeat(40), '--timeout', '2', '--interval', '1']).status).toBe(2);
  });
});
