import { afterAll, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { evaluateGate, parseFailOn } from '../../src/ci/gate.js';
import { runCi } from '../../src/ci/run.js';
import { OpenGrepScanner } from '../../src/scanners/opengrep.js';
import type { ScannerReport } from '../../src/types/index.js';
import { renderCiComment } from '../../src/ci/comment.js';
import { renderCiSummary } from '../../src/ci/summary.js';
import {
  buildCiExecutionOutcome,
  executionFromScan,
  policyForExecutionOutcome,
  sourceErrorsFromMetadata,
  executionGatePolicy,
  type ExecutionScan,
} from '../../src/ci/index.js';
import { ciResultFor, documentFor } from './fixtures.js';

const completed = { tool: 'opengrep', status: 'completed' as const, durationMs: 1, findings: 0 };
function scan(scanner: ScannerReport, error?: string): ExecutionScan {
  return {
    status: error ? 'failed' : 'completed', scanners: [scanner], ...(error ? { error } : {}),
  };
}

describe('CI named execution errors', () => {
  it('keeps a failed scanner distinct from findings and file coverage', () => {
    expect(buildCiExecutionOutcome({
      head: scan({ tool: 'opengrep', status: 'failed', failureKind: 'exit_nonzero', reason: 'engine exited 7', durationMs: 1, findings: 0 }),
    })).toEqual({ errors: [{
      side: 'head', code: 'scanner_failed', id: 'head:opengrep', tool: 'opengrep', reason: 'engine exited 7',
      detail: 'opengrep failed at head (exit_nonzero): engine exited 7', reasonCodes: ['exit_nonzero'],
    }] });
  });

  it('retains native part-report parse failures without inferring affected files', () => {
    expect(buildCiExecutionOutcome({
      head: scan({ ...completed, status: 'failed', failureKind: 'parse_error', reason: 'report failed', sourceErrors: [{ id: 'requested-pack', reason: 'broken.js: syntax error', reasonCodes: ['parseerror'], type: 'parseerror', nativeCode: 3 }] }),
    })).toEqual({ errors: [{
      side: 'head', code: 'parser_error', id: 'head:opengrep:requested-pack', tool: 'opengrep', reason: 'broken.js: syntax error',
      reasonCodes: ['parseerror'], type: 'parseerror', nativeCode: 3, detail: 'head:opengrep:requested-pack: broken.js: syntax error',
    }] });
  });

  it('recognizes bounded cancellation and preserves its native timeout evidence', () => {
    expect(buildCiExecutionOutcome({
      head: scan({ tool: 'opengrep', status: 'failed', failureKind: 'timeout', reason: 'deadline exceeded', durationMs: 1, findings: 0 }),
    }).errors[0]).toMatchObject({ code: 'canceled', reasonCodes: ['timeout'], reason: 'deadline exceeded' });
    expect(buildCiExecutionOutcome({
      head: { ...scan(completed), status: 'cancelled', scanners: [], error: 'scan canceled by operator' },
    }).errors[0]).toMatchObject({ code: 'canceled', reason: 'scan canceled by operator' });
  });

  it('does not turn target noise or an unrecognised record into scanner failure', () => {
    expect(sourceErrorsFromMetadata({ ruleSources: ['unexpected'] })).toEqual([]);
    expect(sourceErrorsFromMetadata({ warnings: 'operator warning text' })).toEqual(undefined);
    expect(sourceErrorsFromMetadata({ ruleSources: [{ id: 'pack', warnings: [{ reason: 'partial parse warning' }] }] })).toEqual([]);
    expect(sourceErrorsFromMetadata({ ruleSources: [{ id: 'pack', errors: [{ level: 'error', type: 'timeout', code: 7, message: 'bound exceeded', path: 'pack.yml', rule_id: 'rule' }] }] })).toEqual([
      { id: 'pack', reason: 'bound exceeded', reasonCodes: ['timeout', '7'], level: 'error', type: 'timeout', nativeCode: 7, path: 'pack.yml', rule_id: 'rule' },
    ]);
    expect(buildCiExecutionOutcome({ base: scan(completed), head: scan(completed) })).toEqual({ errors: [] });
  });

  it.each([undefined, ''])('retains a source diagnostic with absent or empty ID %s rather than erasing it', (id) => {
    const sourceErrors = sourceErrorsFromMetadata({ ruleSources: [{
      ...(id === undefined ? {} : { id }),
      errors: [{ level: 'error', type: 'MysteryType', code: 9, message: 'missing source identity', path: 'pack.yml', rule_id: 'packed.rule' }],
    }] });
    expect(sourceErrors).toEqual([expect.objectContaining({
      id: '(no native source ID recorded)', reason: 'missing source identity', reasonCodes: ['MysteryType', '9'],
      type: 'MysteryType', nativeCode: 9, level: 'error', path: 'pack.yml', rule_id: 'packed.rule',
    })]);
    const execution = buildCiExecutionOutcome({ head: scan({ ...completed, ...(sourceErrors ? { sourceErrors } : {}) }) });
    expect(execution.errors).toEqual([expect.objectContaining({
      code: 'source_error', tool: 'opengrep', side: 'head', reason: 'missing source identity',
      id: 'head:opengrep:(no native source ID recorded)', type: 'MysteryType', nativeCode: 9,
    })]);
  });

  it('keeps fail-closed and fail-open separate from the recorded policy gate', () => {
    const policy = policyForExecutionOutcome({ errors: [{ side: 'head', code: 'canceled', id: 'test', reason: 'timeout', detail: 'timeout' }] }, false);
    expect(policy).toEqual({ errors: [{ side: 'head', code: 'canceled', id: 'test', reason: 'timeout', detail: 'timeout' }], outcome: 'inconclusive', exitCode: 2, processExitCode: 2 });
    expect(policyForExecutionOutcome(policy, true)).toEqual({ ...policy, processExitCode: 0 });
    expect(policyForExecutionOutcome({ errors: [] }, false)).toEqual({ errors: [], outcome: 'pass', exitCode: 0, processExitCode: 0 });
  });
});

describe('execution suppression boundaries', () => {
  it('releases only execution-derived exit 2, not finding failures or independent gaps', async () => {
    const failed = {
      tool: 'opengrep', status: 'failed' as const, reason: 'partial source report',
      failureKind: 'parse_error' as const, durationMs: 1, findings: 0,
    };
    const execution = { errors: [{
      side: 'head' as const, code: 'parser_error' as const, id: 'head:opengrep:config', tool: 'opengrep',
      reason: 'partial source report', detail: 'head:opengrep:config: partial source report', reasonCodes: ['parseerror'],
    }] };
    const result = await ciResultFor({
      base: { scanners: [completed], findings: [] }, head: { status: 'failed', scanners: [failed], findings: [] }, execution,
    });
    expect(executionGatePolicy(result.gate, result.execution, true)).toEqual({ errorsSuppressed: true, processExitCode: 0 });
    expect(executionGatePolicy(result.gate, result.execution, false)).toEqual({ errorsSuppressed: false, processExitCode: 2 });
    expect(renderCiSummary(result, { errorsSuppressed: true })).toContain('"errorsSuppressed": true');

    const coverage = { ...result.gate, inconclusive: [...result.gate.inconclusive, { code: 'analysis_lost' as const, detail: 'independent missing analysis' }] };
    expect(executionGatePolicy(coverage, result.execution, true)).toEqual({ errorsSuppressed: false, processExitCode: 2 });
    expect(renderCiComment({ ...result, gate: coverage }, { errorsSuppressed: true })).not.toContain('Error suppression is enabled');

    const finding = await ciResultFor({
      base: { scanners: [completed], findings: [] },
      head: { status: 'failed', scanners: [failed], findings: [{ rule: 'rule', file: 'src/a.ts', line: 1, severity: 'critical', state: 'reachable' }] },
      scope: 'head', failOn: 'reachable:critical', execution,
    });
    expect(finding.gate).toMatchObject({ outcome: 'inconclusive', exitCode: 2 });
    expect(finding.gate.matched).toHaveLength(1);
    expect(executionGatePolicy(finding.gate, finding.execution, true)).toEqual({ errorsSuppressed: false, processExitCode: 2 });

    // The old direct-CiResult suppression contract remains for imported callers
    // that cannot provide the optional projection. New native CI always can.
    const { execution: _projection, ...legacy } = result;
    expect(executionGatePolicy(legacy.gate, undefined, true)).toEqual({ errorsSuppressed: true, processExitCode: 0 });
    expect(executionGatePolicy({ ...result.gate, outcome: 'policy_failed', exitCode: 1 }, undefined, true)).toEqual({ errorsSuppressed: false, processExitCode: 1 });
  });
});

describe('public evidence and unchanged findings input', () => {
  it('keeps a real second-scanner target-coverage gap closed beside a reported execution error', async () => {
    const failed = {
      tool: 'opengrep', status: 'failed' as const, reason: 'partial source report',
      failureKind: 'parse_error' as const, durationMs: 1, findings: 0,
      sourceErrors: [{ id: 'arniko-core', reason: 'partial source report', reasonCodes: ['parseerror'] }],
    };
    const secretsCompleted = { tool: 'betterleaks', status: 'completed' as const, durationMs: 1, findings: 0 };
    const secretsSkipped = {
      ...secretsCompleted, status: 'skipped' as const, reason: 'betterleaks: not found on PATH',
    };
    const repo = repository();
    mkdirSync(join(repo, 'docs'), { recursive: true });
    writeFileSync(join(repo, 'docs/operator.md'), '# Operator guide, base revision\n');
    commit(repo, 'add the second scanner target');
    writeFileSync(join(repo, 'app.ts'), 'const value = 3;\n');
    writeFileSync(join(repo, 'docs/operator.md'), '# Operator guide, head revision\n');
    commit(repo, 'change both scanner targets');

    const result = await runCi({
      repo, base: 'HEAD~1', head: 'HEAD', failOn: parseFailOn('reachable:critical'), scope: 'diff',
      rulesFor: () => [], rulesSource: null, tools: ['opengrep', 'betterleaks'], graph: 'off',
    }, async ({ side }) => {
      const scanners = side === 'base' ? [completed, secretsCompleted] : [failed, secretsSkipped];
      const error = side === 'head' ? 'partial native source report' : undefined;
      return {
        document: await documentFor({
          scanId: `second-scanner-${side}`, status: error ? 'failed' : 'completed', scanners, findings: [], error,
        }),
        execution: executionFromScan({ status: error ? 'failed' : 'completed', scanners, ...(error ? { error } : {}) }, side),
      };
    });

    // Only betterleaks covers prose. OpenGrep's source failure cannot account
    // for this file becoming unread when betterleaks is independently skipped.
    expect(result.baseCensus.readers('docs/operator.md')).toEqual(new Set(['betterleaks']));
    expect(result.census.readers('docs/operator.md')).toEqual(new Set());
    expect(result.notCompared.headUnread).toEqual(['app.ts', 'docs/operator.md']);
    const regressions = result.gate.inconclusive.filter((reason) => reason.code === 'coverage_regressed');
    expect(regressions).toHaveLength(2);
    expect(regressions).toEqual(expect.arrayContaining([
      { code: 'coverage_regressed', detail: expect.stringContaining('opengrep'), executionDerived: true },
      { code: 'coverage_regressed', detail: expect.stringContaining('betterleaks') },
    ]));
    expect(result.gate.inconclusive).toEqual(expect.arrayContaining([
      { code: 'changed_files_not_analysed', detail: expect.stringContaining('md, ts') },
      { code: 'nothing_comparable', detail: expect.stringContaining('no completed scanner') },
    ]));
    expect(evaluateGate({
      base: result.base.document, head: result.head.document, diff: result.diff, failOn: result.failOn,
      scope: result.scope, changed: result.changed, coverage: { comparable: result.comparable, treesDiffer: true },
      execution: result.execution,
    })).toEqual(result.gate);
    expect(result.gate.outcome).toBe('inconclusive');
    expect(executionGatePolicy(result.gate, result.execution, true)).toEqual({ errorsSuppressed: false, processExitCode: 2 });
    expect(renderCiComment(result, { errorsSuppressed: true })).not.toContain('Error suppression is enabled');
  });

  it('serializes the error and actual process exit while retaining the finding verdict', async () => {
    const result = await ciResultFor({
      base: { scanners: [completed], findings: [] }, head: { scanners: [{ ...completed, findings: 1 }], findings: [{ rule: 'rule', file: 'src/a.ts', line: 1, severity: 'high' }] },
      scope: 'head', failOn: 'reachable:critical',
      execution: { errors: [{ side: 'head', code: 'parser_error', id: 'pack', reason: 'partial parse failed', detail: 'partial parse diagnostic' }] },
    });
    expect(result.gate.exitCode).toBe(2);
    const unsuppressed = renderCiSummary(result);
    expect(JSON.parse(unsuppressed).verdict).toEqual({ outcome: 'inconclusive', exitCode: 2 });
    expect(JSON.parse(unsuppressed).execution).toEqual(result.execution);
    expect(renderCiComment(result)).toContain('inconclusive');
    expect(renderCiComment(result)).toContain('partial parse diagnostic');
    const summary = JSON.parse(renderCiSummary(result, { errorsSuppressed: true }));
    expect(summary.execution).toEqual(result.execution);
    expect(summary.verdict).toEqual({ outcome: 'inconclusive', exitCode: 2, processExitCode: 0, errorsSuppressed: true });
    expect(renderCiComment(result, { errorsSuppressed: true })).toContain('partial parse diagnostic');
    expect(renderCiComment(result, { errorsSuppressed: true })).toContain('process exit is 0');
    expect(renderCiComment(result, { errorsSuppressed: true })).not.toContain('Gate: passed');
    expect(renderCiComment(result)).not.toContain('Error suppression is enabled');
  });

  it('leaves the existing finding gate unchanged when execution succeeds', async () => {
    const result = await ciResultFor({
      base: { scanners: [], findings: [] },
      head: { status: 'completed', scanners: [completed], findings: [{ rule: 'rule', file: 'src/a.ts', line: 1, severity: 'critical', state: 'reachable' }] },
      failOn: 'reachable:critical',
    });
    expect(result.execution).toEqual({ errors: [] });
    expect(result.gate.exitCode, 'the existing fail policy must remain fail-closed in a head-only whole-tree gate').toBe(1);
    expect(result.diff.counts.new).toBe(1);
    expect(evaluateGate({ ...result, base: result.base.document, head: result.head.document, execution: { errors: [] } }).exitCode).toBe(1);
    expect(JSON.parse(renderCiSummary(result)).verdict).toEqual({ outcome: 'policy_failed', exitCode: 1 });
    const previous = await ciResultFor({
      base: { scanners: [completed], status: 'completed', findings: [] }, head: { scanners: [completed], status: 'completed', findings: [] },
    });
    expect(previous.execution).toEqual({ errors: [] });
    expect(previous.gate.exitCode).toBe(0);
  });
});

const root = resolve(import.meta.dirname, '../..');
const cli = join(root, 'dist/cli.js');
const temporaryPaths: string[] = [];
function scratch(prefix: string): string {
  const path = mkdtempSync(join(tmpdir(), `arniko-ci-${prefix}-`));
  temporaryPaths.push(path);
  return path;
}
function commit(dir: string, message: string): void {
  execFileSync('git', ['-C', dir, 'add', '.']);
  execFileSync('git', ['-C', dir, '-c', 'user.email=test@example.invalid', '-c', 'user.name=test', 'commit', '--quiet', '-m', message]);
}
function stubDirectory(alwaysDelay = false): string {
  const dir = scratch('stub');
  const script = `#!/usr/bin/env node
const print = () => {
  const file = process.argv[process.argv.length - 1];
  const relative = file.split('/').pop();
  const matching = true; // The stub serves each materialised side's whole tree.
  const results = [{
    check_id: 'test.value', path: 'app.ts',
    start: { line: 1, col: 1 }, end: { line: 1, col: 5 },
    extra: { message: 'test finding', severity: 'ERROR', lines: 'const value = 2;', metadata: {} }
  }];
  const errors = process.env.ARNIKO_TEST_PARSE_ERROR ? [{level:'error',type:'parseerror',code:3,message:'broken.js: syntax error'}] : [];
  process.stdout.write(JSON.stringify({results, errors, paths: {scanned: ['app.ts']}}));
};
if (process.argv.includes('--version')) {
  process.stdout.write(JSON.stringify({version: '2.0.0'}));
} else if (${alwaysDelay}) {
  setTimeout(print, 60_000);
} else {
  print();
};
`;
  writeFileSync(join(dir, 'opengrep'), script, { encoding: 'utf8', mode: 0o755 });
  chmodSync(join(dir, 'opengrep'), 0o755);
  return dir;
}
function repository(): string {
  const dir = scratch('repo');
  execFileSync('git', ['init', '--quiet', dir]);
  execFileSync('git', ['-C', dir, 'checkout', '--quiet', '-b', 'main']);
  writeFileSync(join(dir, 'app.ts'), 'const value = 1;\n');
  commit(dir, 'base');
  mkdirSync(join(dir, '.ci'), { recursive: true });
  writeFileSync(join(dir, 'app.ts'), 'const value = 2;\n');
  commit(dir, 'unchanged input under test');
  return dir;
}
afterAll(() => { for (const path of temporaryPaths) rmSync(path, { recursive: true, force: true }); });

describe('built CLI execution-outcome policy (stubbed native engine)', () => {
  const bin = stubDirectory();
  const environment = (extra: Record<string, string> = {}): NodeJS.ProcessEnv => ({
    ...process.env,
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    ARNIKO_OPENGREP_BIN: join(bin, 'opengrep'),
    ARNIKO_SEVERITY_MODE: 'raw',
    ARNIKO_INCLUDE_DEV: '1',
    CI: '1',
    OPENGREP_RULES: join(root, 'rules/first-party/javascript.yml'),
    GIT_AUTHOR_NAME: 'Test', GIT_AUTHOR_EMAIL: 'test@example.invalid',
    GIT_COMMITTER_NAME: 'Test', GIT_COMMITTER_EMAIL: 'test@example.invalid',
    ...extra,
  });

  it('is fail-closed for a partial parser error even with usable findings, and explicitly fail-open when opted in', () => {
    const repo = repository();
    const summary = join(repo, '.ci/summary.md');
    const output = join(repo, '.ci/comment.md');
    const args = [cli, 'ci', '--target', repo, '--tools', 'opengrep', '--no-graph', '--base', 'HEAD~1', '--head', 'HEAD', '--no-suppress-errors', '--summary', summary, '--output', output];
    const env = environment({ ARNIKO_TEST_PARSE_ERROR: '1' });
    const closed = spawnSync(process.execPath, args, { encoding: 'utf8', env, timeout: 90_000 });
    expect(closed.status, closed.stderr + closed.stdout).toBe(2);
    const recorded = JSON.parse(readFileSync(summary, 'utf8'));
    expect(recorded.execution.errors.length).toBeGreaterThan(0);
    expect(recorded.execution.errors.map((error: { side: string; code: string; reasonCodes?: string[] }) => ({
      side: error.side, code: error.code, reasonCodes: error.reasonCodes,
    })), JSON.stringify(recorded, null, 2)).toEqual([
      { side: 'base', code: 'parser_error', reasonCodes: ['parseerror', '3'] },
      { side: 'head', code: 'parser_error', reasonCodes: ['parseerror', '3'] },
    ]);
    expect(recorded.verdict).toEqual({ outcome: 'inconclusive', exitCode: 2 });
    // The supported CI outputs retain partial findings: the summary has both
    // sides' finding totals, and the pull-request comment has the scanner state.
    expect(recorded.head.summary.total).toBeGreaterThan(0);
    expect(recorded.base.summary.total).toBeGreaterThan(0);
    expect(readFileSync(output, 'utf8')).toContain('did not finish');
    const open = spawnSync(process.execPath, [...args, '--suppress-errors'], { encoding: 'utf8', env, timeout: 90_000 });
    expect(open.status, open.stderr + open.stdout).toBe(0);
    expect(open.stderr).toContain('Errors suppressed: the gate is inconclusive (exit 2)');
    expect(open.stderr).toContain('execution errors and coverage evidence are retained');
    expect(open.stderr).toContain('process exit is 0');
    expect(open.stdout).toBe('');
    const suppressed = JSON.parse(readFileSync(summary, 'utf8'));
    expect(suppressed.execution).toEqual(recorded.execution);
    expect(suppressed.verdict).toEqual({ outcome: 'inconclusive', exitCode: 2, processExitCode: 0, errorsSuppressed: true });
  }, 200_000);

  it('turns a real adapter deadline into preserved cancellation evidence and explicit process suppression', async () => {
    const target = repository();
    const timeoutBin = stubDirectory(true);
    const raw = await new OpenGrepScanner({
      binary: join(timeoutBin, 'opengrep'), rules: [join(root, 'rules/first-party/javascript.yml')], timeoutMs: 250,
    }).run({ type: 'codebase', identifier: target });
    expect(raw.status).toBe('failed');
    expect(raw.reason).toMatch(/opengrep timed out after/);
    if (raw.status !== 'failed') throw new Error('the real native deadline must fail the adapter');
    const sourceErrors = sourceErrorsFromMetadata(raw.metadata);
    expect(sourceErrors).toEqual([expect.objectContaining({ reasonCodes: ['timeout'] })]);
    const scanner: ScannerReport = {
      tool: raw.tool, status: raw.status, durationMs: raw.durationMs ?? 0,
      findings: raw.findings.length,
      ...(raw.reason ? { reason: raw.reason } : {}),
      ...(raw.failureKind ? { failureKind: raw.failureKind } : {}),
      ...(sourceErrors && sourceErrors.length > 0 ? { sourceErrors } : {}),
    };
    const execution = executionFromScan({
      status: raw.status, scanners: [scanner], ...(raw.error ? { error: raw.error } : {}),
    });
    expect(execution.errors).toEqual([expect.objectContaining({
      side: 'head', code: 'canceled', reasonCodes: ['timeout'], reason: expect.stringMatching(/timed out after/),
    })]);
    const result = await ciResultFor({
      base: { status: 'completed', scanners: [completed], findings: [] },
      head: { status: 'failed', scanners: [scanner], findings: [] },
      execution,
    });
    expect(result.gate).toMatchObject({ outcome: 'inconclusive', exitCode: 2 });
    expect(JSON.parse(renderCiSummary(result)).verdict).toEqual({ outcome: 'inconclusive', exitCode: 2 });
    expect(JSON.parse(renderCiSummary(result, { errorsSuppressed: true })).verdict).toEqual({
      outcome: 'inconclusive', exitCode: 2, processExitCode: 0, errorsSuppressed: true,
    });
    expect(JSON.parse(renderCiSummary(result)).execution).toEqual(execution);
  }, 30_000);

  it('preserves a pass exit for an unchanged successful input', () => {
    const repo = repository();
    const summary = join(repo, '.ci/summary.md');
    const output = join(repo, '.ci/comment.md');
    // This path uses the real current CLI and current engine adapter; the
    // executable is a local JSON fixture, not the supplier binary.
    const run = spawnSync(process.execPath, [
      cli, 'ci', '--target', repo, '--tools', 'opengrep', '--no-graph',
      '--base', 'HEAD', '--head', 'HEAD', '--fail-on', 'reachable:high', '--no-suppress-errors',
      '--summary', summary, '--output', output,
    ], { encoding: 'utf8', env: environment(), timeout: 90_000 });
    expect(run.status, run.stderr + run.stdout).toBe(0);
    const recorded = JSON.parse(readFileSync(summary, 'utf8'));
    expect(recorded.execution).toEqual({ errors: [] });
    expect(recorded.verdict).toEqual({ outcome: 'pass', exitCode: 0 });
    expect(readFileSync(output, 'utf8')).toContain('Gate: passed');
  }, 200_000);

  it('preserves report-only mode and older results without an execution projection', async () => {
    const errors = [{ side: 'head' as const, code: 'parser_error' as const, id: 'pack', reason: 'partial parse', detail: 'partial parse' }];
    const reportOnly = await ciResultFor({
      base: { status: 'failed', scanners: [], findings: [] },
      head: { status: 'failed', scanners: [], findings: [] },
      failOn: 'none', execution: { errors },
    });
    expect(reportOnly.gate).toEqual({ outcome: 'not_gated', exitCode: 0, matched: [], inconclusive: [
      { code: 'parser_error', detail: 'partial parse', executionDerived: true },
      { code: 'scan_incomplete', detail: 'the head scan did not complete: no reason recorded' },
      { code: 'no_scanners_completed', detail: 'no scanner completed at head, so the head findings are not a result' },
    ] });
    expect(reportOnly.execution).toEqual({ errors });
    expect(JSON.parse(renderCiSummary(reportOnly)).execution).toEqual({ errors });
    expect(JSON.parse(renderCiSummary(reportOnly, { errorsSuppressed: false })).verdict).toEqual({ outcome: 'not_gated', exitCode: 0 });
    const { execution: _execution, ...previous } = reportOnly;
    const previousWithoutProjection = await ciResultFor({
      base: { scanners: [completed], status: 'completed', findings: [] },
      head: { scanners: [completed], status: 'completed', findings: [] },
    });
    expect(JSON.parse(renderCiSummary(previousWithoutProjection)).execution).toEqual({ errors: [] });
    expect(JSON.parse(renderCiSummary(previous)).execution).toEqual({ errors: [] });
    expect(JSON.parse(renderCiSummary(previous)).execution).toEqual({ errors: [] });
    expect(evaluateGate({
      base: previousWithoutProjection.base.document, head: previousWithoutProjection.head.document, diff: previousWithoutProjection.diff,
      failOn: previousWithoutProjection.failOn, scope: previousWithoutProjection.scope, changed: previousWithoutProjection.changed,
    })).toEqual(previousWithoutProjection.gate);
  });
});
