/**
 * The request-level proof, end to end.
 *
 * Needs docker, because the proof runs in a sandbox like every other check. The
 * fixture is a small Flask application with a vulnerable and a safe handler per
 * family, so the same driver has to prove one and refute the other: a canary that
 * cannot tell them apart fails here rather than in a report.
 *
 * The two properties that decide whether this mechanism is worth publishing are
 * both asserted: the whole tree costs **one** server (every finding shares the
 * boot), and a target that does not start is `inconclusive` with the boot failure
 * as its reason, never `refuted`.
 */

import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { proveByRequest } from '../../src/verify/request/driver.js';
import { sandboxRunnable } from '../support/environment.js';

// See tests/support/environment.ts: a daemon is not the capability, a limited
// container is.
const sandbox = sandboxRunnable();
if (!sandbox.ok) console.warn(`[verify request driver] skipped, this host cannot run the sandbox: ${sandbox.reason}`);

const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'request-app', 'app.py');

/** A line inside the handler for a route, so the target resolver picks that route. */
function lineOf(source: string, needle: string): number {
  const index = source.split('\n').findIndex((line) => line.includes(needle));
  if (index < 0) throw new Error(`fixture has no line containing ${needle}`);
  return index + 1;
}

describe.skipIf(!sandbox.ok)('proving by making the request', () => {
  it('proves the vulnerable handler and refutes the safe one, on one server for the tree', async () => {
    const { readFileSync } = await import('node:fs');
    const source = readFileSync(FIXTURE, 'utf8');
    const cases = [
      { case: 'cmdi-vulnerable', needle: "subprocess.run(f'echo {bar}'", cwe: 'CWE-78', want: 'proven', channel: 'form' },
      { case: 'cmdi-safe', needle: "subprocess.run(['echo', bar]", cwe: 'CWE-78', want: 'not-reproducible', channel: undefined },
      { case: 'sqli-vulnerable', needle: 'sql = f"SELECT username from USERS where password', cwe: 'CWE-89', want: 'proven', channel: 'form' },
      { case: 'sqli-safe', needle: "sql = 'SELECT username from USERS where password = ?'", cwe: 'CWE-89', want: 'not-reproducible', channel: undefined },
      { case: 'pathtraver-vulnerable', needle: "open(os.path.join(FILES, bar), 'r', encoding='utf-8')", cwe: 'CWE-22', want: 'proven', channel: 'cookie' },
      { case: 'pathtraver-safe', needle: "os.path.basename(request.args.get", cwe: 'CWE-22', want: 'not-reproducible', channel: undefined },
      { case: 'xss-vulnerable', needle: 'f\'<p>value: {bar}</p>\'', cwe: 'CWE-79', want: 'proven', channel: 'query' },
      { case: 'xss-safe', needle: 'return f\'<p>value: {escape(bar)}</p>\'', cwe: 'CWE-79', want: 'not-reproducible', channel: undefined },
    ];

    const run = await proveByRequest({
      projectRoot: dirname(FIXTURE),
      candidates: cases.map((entry) => ({ case: entry.case, file: 'app.py', line: lineOf(source, entry.needle), cwe: entry.cwe })),
      timeoutMs: 180_000,
    });

    expect(run.boot.started).toBe(true);
    expect(run.skipped).toEqual([]);
    expect(run.attempts).toHaveLength(cases.length);

    for (const entry of cases) {
      const attempt = run.attempts.find((candidate) => candidate.case === entry.case);
      expect(attempt, `${entry.case} was not attempted`).toBeDefined();
      expect(attempt?.verdict, `${entry.case}: ${attempt?.reason}`).toBe(entry.want);
      expect(attempt?.record.mechanism).toBe('http_request');
      if (entry.channel) expect(attempt?.record.request?.witness?.channel).toBe(entry.channel);
    }

    // One boot, eight findings: the lifecycle is per tree, not per finding.
    const proven = run.attempts.filter((attempt) => attempt.verdict === 'proven');
    expect(proven).toHaveLength(4);

    // Every attempt carries its own canary token. A shared token hides the
    // second finding's effect behind the first one's file and reads as a
    // refutation, so uniqueness is a correctness property, not hygiene.
    const tokens = run.attempts.flatMap((attempt) => (attempt.record.request?.attempts ?? []).map((entry) => /[0-9a-f]{8}/.exec(entry.payload)?.[0] ?? ''));
    const carried = tokens.filter((token) => token !== '');
    expect(carried.length).toBeGreaterThan(0);
    expect(new Set(carried).size).toBe(carried.length);
  }, 240_000);

  it('records a target that does not start as inconclusive, with the boot failure as the reason', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-bootfail-'));
    writeFileSync(
      join(root, 'app.py'),
      `from flask import Flask, request
app = Flask(__name__)

@app.route('/v1/inject', methods=['POST'])
def inject():
    return eval(request.form.get('BenchmarkTest99999'))

if __name__ == '__main__':
    raise SystemExit('fixture refuses to boot')
`,
    );

    const run = await proveByRequest({
      projectRoot: root,
      candidates: [{ case: 'no-boot', file: 'app.py', line: 5, cwe: 'CWE-95' }],
      timeoutMs: 120_000,
      bootTimeoutMs: 30_000,
    });

    expect(run.boot.started).toBe(false);
    expect(run.attempts).toHaveLength(1);
    expect(run.attempts[0]?.verdict).toBe('inconclusive');
    expect(run.attempts[0]?.reason).toMatch(/did not start/);
  }, 180_000);
});
