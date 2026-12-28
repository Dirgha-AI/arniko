/**
 * The scan's speed budget.
 *
 * Every scan pays a fixed cost before and after its scanners do anything: node
 * boots, the module graph loads, the contract schema compiles, the document is
 * assembled and written. That cost is not set by the target or by the tools a
 * user asked for, so it is invisible to every functional test in this suite —
 * which is how it reached 1.3 s on a fixture where the scanners themselves take
 * 140 ms.
 *
 * This drives the built CLI, reads the stage table it prints, and fails when a
 * figure crosses its budget. The scanners here run in process and need no
 * binaries, so the numbers are about this program and not about what the runner
 * has installed.
 *
 * Every figure is measured, not chosen. A budget is set above the measured
 * value with headroom for a slower runner, and a change that makes the scan
 * slower is expected to raise it deliberately rather than slip under it.
 *
 * `pnpm build` must run before this file, as it must for `cli.test.ts`: this
 * spawns `dist/cli.js`, because the compiled binary is what ships.
 */
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const fixture = join(repoRoot, 'tests', 'fixtures', 'cli-smoke');

/**
 * In-process scanners only: the budget is about our overhead, not a binary's or
 * a service's. `owasp-llm-top10` used to sit here — it returned `completed`
 * against an unreachable endpoint — but it now fails closed with
 * `service_unavailable` (DIRG-13), which left only 4 of 5 completing wherever
 * no local model service was listening and made this file's `5 of 5` check
 * environment-sensitive. `arniko-secrets` is first-party and in-process, so it
 * completes anywhere.
 */
const TOOLS = 'indirect-injection,agentic-security,arniko-secrets,rebuff,tool-attestation';

/**
 * Budgets as multiples of a unit measured in the same minute on the same box.
 *
 * A fixed millisecond budget on unknown hardware is a coin flip dressed as a
 * regression test: 355.8 ms against a 350 ms cap failed on a loaded machine and
 * passed three times alone, and the crew has spent evenings chasing that red.
 *
 * The unit is the cost of doing nothing at all: a bare `node -e ""` process,
 * spawned the same way the CLI is. Everything arniko pays before a scanner runs
 * — node boot, the module graph, argument parsing — scales with the same two
 * things the unit scales with, core count and CPU contention, so the ratio
 * between them survives a busy machine. Measured on ubuntu-24.04, node 24, at
 * the commit this was written: `arniko --version` and a scan's startup stage
 * are 10-13.3 units, a warm scan 21-24. Under four CPU burners on a two-core box
 * the unit rose from 27 ms to 149 ms and the startup ratio held at 10.8, which
 * is the property a millisecond budget does not have.
 *
 * The multiples carry 1.35-1.8× over the measured ratio, less on a fast box
 * where the unit is small. A real regression is additive — an import, a schema
 * compile, a poll loop — so it clears the ratio: 600 ms of extra scan work
 * trebles startup here. The budget is set to catch that class, which already
 * shipped once at 570 ms of startup against 140 ms of scanners.
 *
 * Startup and total were raised on 2026-12-28 after the node 22 GitHub runner
 * measured 18.4, 18.6 and 20.2 units of startup and 41.5 units for the warm
 * scan against the 18- and 40-unit multiples, on commits whose node 24 run
 * passed the same file. 24 and 50 keep 1.8-2.4× over the measured ratios and
 * still clear the additive class: 600 ms of extra work is ~25 units at a
 * 24 ms unit, which takes startup from 10-13 units to 35-38.
 *
 * `--version` was raised from 18 to 24 on 2026-12-28 after the same node 22
 * runner measured 20.2 units for `arniko --version` (500 ms against a 445 ms
 * budget at a 24.7 ms unit) on the docs-only merge 673f8e4, whose node 24 run
 * passed the same file.
 *
 * Aggregation is the one stage that does not scale with process spawn, because
 * it is CPU work after boot. Its multiples are set from its spread on a fast box
 * (0.4-1.15 units) with room for the scheduler, not from its best run: at 1.2
 * the budget sat within a millisecond of the shipped figure, which is the false
 * red this file exists to remove. That spread survives a busy machine but not a
 * different one — the two-core runner this suite lives on measures ~6 units,
 * with the schema compile landing inside the stage instead of the scanner wait
 * — so the aggregation floor below carries one compile's cost on any box, and
 * the multiple stays the fast-box tripwire. Both have to hold.
 *
 * `--version` is measured and asserted separately for the same reason. A cost
 * the CLI pays on every run needs its own ratio, because a scan's startup stage
 * only sees what happens after argument parsing begins.
 */
const BUDGET_MULTIPLE = {
  /** Node boot, the module graph, argument parsing, printing a version. */
  version: 24,
  /** Becoming able to scan: the same work, then the scan's own setup. */
  startup: 24,
  /** Assembling and validating the contract document. */
  aggregation: 3.0,
  /** The whole warm scan, on a tree this small and scanners that need no binary. */
  total: 50,
};

/**
 * Floors in milliseconds, so a very fast box does not set a budget below what a
 * node process costs whatever the hardware: 200 ms is already less than a
 * trivial JS program takes to boot on the fastest runner we have.
 *
 * Aggregation's floor is a different invariant: one schema compile. The stage
 * assembles and validates the contract document, and validating means ajv
 * compiling `schema/findings-2.schema.json` — 53 KB, about 90 ms of CPU on a
 * fast core (the comment in `validate.ts` says the same) and 62-181 ms measured
 * on the two-core runner this suite actually lives on. `handleScan` warms that
 * compile so it hides inside the scanner wait, but whether it hides is a race
 * between two fixed costs: on a fast box the scan outlasts the compile and the
 * stage reads 0.4-1.15 units, while on the two-core runner the whole scan is
 * ~160 ms, the compile cannot fit inside it, and the stage pays it openly —
 * 176-180 ms measured, ~6 units, against the 3-unit multiple the fast box
 * calibrated. The multiple stays as the fast-box tripwire; the floor says the
 * stage may always pay one compile wherever it runs.
 *
 * That floor was 250 ms and it was inside the compile's own spread, not above
 * it: the same stage measured 255-267 ms on the GitHub runner on 2026-12-23
 * while the commit under test touched no scan code at all, twice. A floor a
 * slow compile can cross is the false red this file exists to remove, so the
 * floor is 400 ms — 1.5x the worst figure measured, and one compile plus the
 * stage's assembly with room for the scheduler on top of that. The tradeoff is
 * named rather than hidden: at 400 ms this stage no longer catches a single
 * extra compile on a quiet box (35 ms of stage plus 62-181 ms of compile stays
 * under it), and it does catch a poll loop, a second compile beside a real one,
 * or anything else that adds ~150 ms of work to the stage. The additive
 * process-cost class stays with the startup and total budgets, which the same
 * measurements did not touch.
 */
const BUDGET_FLOOR = { version: 200, startup: 200, aggregation: 400, total: 450 };

/**
 * Past this, the box cannot be measured on and the run is skipped rather than
 * failed, after three attempts a second apart. A ratio is still a ratio on a
 * loaded machine, but at 5 s for an empty process the numbers are about the
 * scheduler, not about arniko, and a red here would be noise the crew has to
 * triage. The skip prints the unit it measured, so a run that never judged the
 * budget cannot read as a run that passed it.
 */
const UNMEASURABLE_UNIT_MS = 5000;

/** The platform the budgets below were calibrated on. CI runs this file nowhere else. */
const CALIBRATED_PLATFORM = 'linux';

interface Stages {
  [stage: string]: number;
}

interface Scan {
  exits: number;
  stages: Stages;
  output: string;
  /** Wall clock of the child process, which includes everything the table does not. */
  elapsedMs: number;
}

function readStages(stderr: string): Stages {
  const stages: Stages = {};
  for (const line of stderr.split('\n')) {
    const match = /^(\w+)\s*\|\s*([\d.]+)\s*\|/.exec(line);
    if (match) stages[match[1]!] = Number(match[2]);
  }
  return stages;
}

/** The median of five spawn timings, so one scheduler hiccup does not set a budget. */
function medianSpawnMs(args: string[]): number {
  const runs: number[] = [];
  for (let i = 0; i < 5; i++) {
    const startedAt = process.hrtime.bigint();
    const result = spawnSync(process.execPath, args, { cwd: repoRoot, encoding: 'utf8', timeout: 60_000 });
    if (result.error) throw result.error;
    if (result.status !== 0) {
      throw new Error(`\`node ${args.join(' ')}\` exited ${result.status}: ${result.stderr}`);
    }
    runs.push(Number(process.hrtime.bigint() - startedAt) / 1e6);
  }
  runs.sort((a, b) => a - b);
  return runs[Math.floor(runs.length / 2)]!;
}

/** How long this box takes to do nothing: a node process with an empty program. */
function unitMs(): number {
  return medianSpawnMs(['-e', '']);
}

/**
 * The unit, or null when the box will not settle: three rounds, a second apart,
 * none of which produced a unit fit to measure against.
 */
function measurableUnit(): number | null {
  // The reason goes to stderr because vitest 2's `ctx.skip()` takes no message,
  // and a skip with nothing beside it reads as a pass in a summary line.
  //
  // The budgets are calibrated against ubuntu/node 24, which is the only platform
  // CI runs this file on. A different platform class moves the empty-process unit
  // far enough that the ratios stop holding - Windows measures ~181 ms per empty
  // process against ~31 ms on the runner - which would report a machine
  // difference as a regression in arniko. Off that platform the budget cannot be
  // judged, so it is not judged.
  if (process.platform !== CALIBRATED_PLATFORM) {
    console.warn(
      `scan-budget: these budgets are calibrated on ${CALIBRATED_PLATFORM}/node 24 and this box is ` +
        `${process.platform}, where the empty-process unit differs too far for the ratios to mean ` +
        `anything; the budget was not judged.`,
    );
    return null;
  }
  let unit = unitMs();
  for (let attempt = 0; attempt < 2 && unit > UNMEASURABLE_UNIT_MS; attempt++) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1000);
    unit = unitMs();
  }
  if (unit > UNMEASURABLE_UNIT_MS) {
    console.warn(
      `scan-budget: an empty node process cost ${unit.toFixed(0)} ms over three attempts, ` +
        `so this box cannot be measured on and the budget was not judged.`,
    );
    return null;
  }
  return unit;
}

/** How long the CLI takes to do nothing: node boot, argv, a version string. */
function versionMs(): number {
  return medianSpawnMs([cli, '--version']);
}

/**
 * Three scans, and the middle figure for each stage. Startup reads a module
 * graph where the unit reads almost nothing, so under page-cache or IO
 * contention startup inflates faster than the unit: one in six samples here
 * measured 18.4 units against an 18-unit budget with nothing wrong. A median of
 * three costs about three seconds and takes that tail out.
 */
function medianScans(): Scan {
  const runs = [scan(), scan(), scan()];
  // A run that did not scan measures nothing, and a median over two deadline
  // failures and one real scan would be a real scan. Fail on the first bad one.
  for (const run of runs) {
    expect(run.output).toMatch(/5 of 5 scanners completed/);
    expect(run.exits).toBe(0);
  }
  const middle = (values: number[]): number => values.slice().sort((a, b) => a - b)[1]!;
  const stages: Stages = {};
  for (const stage of Object.keys(runs[0]!.stages)) {
    stages[stage] = middle(runs.map((run) => run.stages[stage] ?? 0));
  }
  return {
    exits: runs[0]!.exits,
    stages,
    output: runs[0]!.output,
    elapsedMs: middle(runs.map((run) => run.elapsedMs)),
  };
}

/** The budget for one figure, from the unit this run measured. */
function budget(figure: keyof typeof BUDGET_MULTIPLE, unit: number): number {
  return Math.max(unit * BUDGET_MULTIPLE[figure], BUDGET_FLOOR[figure]);
}

function scan(): Scan {
  const startedAt = process.hrtime.bigint();
  const result = spawnSync(process.execPath, [cli, 'scan', '--target', fixture, '--tools', TOOLS], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: {
      ...process.env,
      ARNIKO_STAGES: '1',
      // A scan must not reach for a database or a log sink the test did not ask for.
      ARNIKO_DATABASE_URL: '',
      DATABASE_URL: '',
      ARNIKO_LOG_LEVEL: 'error',
    },
  });
  const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
  if (result.error) throw result.error;

  const stderr = result.stderr ?? '';
  const stages = readStages(stderr);
  if (Object.keys(stages).length === 0) {
    throw new Error(`the scan printed no stage table, so it cannot be measured:\n${stderr}`);
  }
  return {
    exits: result.status ?? -1,
    stages,
    output: `${result.stdout ?? ''}${stderr}`,
    elapsedMs,
  };
}

describe.skipIf(!existsSync(cli))('scan speed budget', () => {
  it('keeps the fixed cost of a scan inside its budget', (ctx) => {
    // The unit is the box's cost of doing nothing, measured here, so the budgets
    // below are about arniko's overhead on this machine and not about this
    // machine's speed.
    const unit = measurableUnit();
    if (unit === null) {
      ctx.skip();
      return;
    }
    const version = versionMs();
    const run = medianScans();

    // The message carries every number, because a failure here has to say what
    // the box did when it was doing nothing as well as what the scan cost.
    expect(
      version,
      `arniko --version took ${version.toFixed(0)} ms against ${budget('version', unit).toFixed(0)} ms (empty node process: ${unit.toFixed(0)} ms)`,
    ).toBeLessThanOrEqual(budget('version', unit));
    expect(
      run.stages['startup'],
      `startup ${run.stages['startup']} ms against ${budget('startup', unit).toFixed(0)} ms (empty node process: ${unit.toFixed(0)} ms)`,
    ).toBeLessThanOrEqual(budget('startup', unit));
    expect(
      run.stages['aggregation'],
      `aggregation ${run.stages['aggregation']} ms against ${budget('aggregation', unit).toFixed(0)} ms (empty node process: ${unit.toFixed(0)} ms)`,
    ).toBeLessThanOrEqual(budget('aggregation', unit));
  });

  // The point of the budgets above: the part of a scan that is not the scanners
  // has to stay a small fraction of it. When it was not — 570 ms of startup,
  // 110 ms of schema compilation, up to 500 ms of polling against 140 ms of
  // scanners — both cases failed.
  it('holds its budget on a repeated scan, when every cache it has is already warm', (ctx) => {
    // The second run in one process is not what this measures: each scan is its
    // own process, so a warm run is the second process against the same tree,
    // with the page cache warm and any index already built.
    const unit = measurableUnit();
    if (unit === null) {
      ctx.skip();
      return;
    }
    scan();
    const warm = medianScans();

    expect(
      warm.stages['startup'],
      `startup ${warm.stages['startup']} ms against ${budget('startup', unit).toFixed(0)} ms (empty node process: ${unit.toFixed(0)} ms)`,
    ).toBeLessThanOrEqual(budget('startup', unit));
    expect(
      warm.elapsedMs,
      `whole scan ${warm.elapsedMs.toFixed(0)} ms against ${budget('total', unit).toFixed(0)} ms (empty node process: ${unit.toFixed(0)} ms)`,
    ).toBeLessThanOrEqual(budget('total', unit));
  });

});
