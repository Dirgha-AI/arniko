/**
 * Canary judgements.
 *
 * These are the tests that stand between the driver and a confident lie. The
 * direction that matters most is `refuted`: it is only available when the run can
 * show the payload reached the code, so a case that truncated or blocked the
 * payload before the sink is `inconclusive` and these tests say so explicitly.
 */

import { describe, expect, it } from 'vitest';
import { CANARIES, canaryRefusal, judge, type Observation } from '../../src/verify/request/canary.js';

function observation(overrides: Partial<Observation>): Observation {
  return { id: 'a', channel: 'form', name: 'n', payload: 'p', status: 200, body: '', created: [], ...overrides };
}

describe('CWE-78 command injection', () => {
  const canary = CANARIES['CWE-78'];

  it('proves when the payload created its file', () => {
    const token = 'abc123';
    const payload = canary.payloads(token)[0] ?? '';
    const verdict = judge(canary, [observation({ payload, created: ['/tmp/arniko-abc123.txt'] })], token);
    expect(verdict.verdict).toBe('proven');
    expect(verdict.witness?.channel).toBe('form');
  });

  it("does not prove on another attempt's file", () => {
    const token = 'abc123';
    const payload = canary.payloads(token)[0] ?? '';
    const verdict = judge(canary, [observation({ payload, created: ['/tmp/arniko-zzz999.txt'] })], token);
    expect(verdict.verdict).not.toBe('proven');
  });

  it('refutes only when the command text was echoed back', () => {
    const token = 'abc123';
    const payload = canary.payloads(token)[0] ?? '';
    const echoed = judge(canary, [observation({ payload, body: `echo q${token}` })], token);
    expect(echoed.verdict).toBe('refuted');
    const silent = judge(canary, [observation({ payload, body: 'nothing here' })], token);
    expect(silent.verdict).toBe('inconclusive');
    expect(silent.reason).toMatch(/never appeared in the response/);
  });
});

describe('CWE-89 SQL injection', () => {
  const canary = CANARIES['CWE-89'];

  it('proves on a row the query could not have returned', () => {
    const verdict = judge(canary, [observation({ body: 'results: User01 foo' })], 'abc123');
    expect(verdict.verdict).toBe('proven');
  });

  it('refutes when the predicate was echoed and no row came back', () => {
    const verdict = judge(canary, [observation({ body: "Results set is empty for query: SELECT username from USERS where password = '' OR '1'='1'" })], 'abc123');
    expect(verdict.verdict).toBe('refuted');
  });

  it('is inconclusive when the value never reached the query', () => {
    const verdict = judge(canary, [observation({ body: 'Results set is empty for query: SELECT 1' })], 'abc123');
    expect(verdict.verdict).toBe('inconclusive');
  });
});

describe('CWE-22 path traversal', () => {
  const canary = CANARIES['CWE-22'];
  const token = 'abc123';

  it('plants the file it looks for, above the directory the case reads from', () => {
    expect(canary.plant?.(token)).toEqual([{ path: 'arniko-abc123.txt', contents: 'ARNIKO-IN-abc123' }]);
    expect(canary.payloads(token)[0]).toBe('../arniko-abc123.txt');
  });

  it('proves when the planted contents came back', () => {
    const verdict = judge(canary, [observation({ body: 'read ../arniko-abc123.txt: ARNIKO-IN-abc123' })], token);
    expect(verdict.verdict).toBe('proven');
  });

  it('proves when the traversal path was reported as readable', () => {
    const verdict = judge(canary, [observation({ body: "Access to file: './testfiles/../arniko-abc123.txt' created." })], token);
    expect(verdict.verdict).toBe('proven');
  });

  it('refutes when the traversal path was named and reported as missing', () => {
    const verdict = judge(canary, [observation({ body: "File 'arniko-abc123.txt' does not exist." })], token);
    expect(verdict.verdict).toBe('refuted');
  });

  it('is inconclusive when the payload was dropped before the filesystem call', () => {
    const verdict = judge(canary, [observation({ body: "File './testfiles/' exists." })], token);
    expect(verdict.verdict).toBe('inconclusive');
  });
});

describe('CWE-79 cross-site scripting', () => {
  const canary = CANARIES['CWE-79'];
  const token = 'abc123';

  it('proves on the raw tag', () => {
    const verdict = judge(canary, [observation({ body: "bar is '<b qabc123>'" })], token);
    expect(verdict.verdict).toBe('proven');
  });

  it('refutes when the marker was escaped', () => {
    const verdict = judge(canary, [observation({ body: "bar is '&#x3c;b&#x20;qabc123&#x3e;'" })], token);
    expect(verdict.verdict).toBe('refuted');
  });

  it('is inconclusive on a payload the case truncated before the marker', () => {
    // The marker is gone but a prefix survived: the value was delivered
    // partially, which is not a test of the finding.
    const verdict = judge(canary, [observation({ body: "bar is '<b'" })], token);
    expect(verdict.verdict).toBe('inconclusive');
  });
});

describe('CWE-95 code injection', () => {
  const canary = CANARIES['CWE-95'];
  const token = 'abc123';

  it('proves when the evaluated payload created its file', () => {
    const verdict = judge(canary, [observation({ created: ['/tmp/arniko-abc123.txt'], body: 'qabc123' })], token);
    expect(verdict.verdict).toBe('proven');
  });

  it('refutes when the marker was echoed and nothing was executed', () => {
    const verdict = judge(canary, [observation({ body: 'you said: abc123' })], token);
    expect(verdict.verdict).toBe('refuted');
  });
});

describe('what is never a verdict', () => {
  const canary = CANARIES['CWE-78'];

  it('never refutes a finding whose request failed', () => {
    const transport = judge(canary, [observation({ status: null, error: 'ConnectionRefusedError' })], 'abc123');
    expect(transport.verdict).toBe('inconclusive');
    expect(transport.reason).toMatch(/did not answer/);
  });

  it('never refutes a finding the application answered with a server error', () => {
    const serverError = judge(canary, [observation({ status: 500, body: 'Internal Server Error' })], 'abc123');
    expect(serverError.verdict).toBe('inconclusive');
  });

  it('never proves CWE-90, because it has no canary', () => {
    const verdict = judge(CANARIES['CWE-90'], [observation({ body: 'anything at all' })], 'abc123');
    expect(verdict.verdict).toBe('inconclusive');
  });

  it('never proves CWE-918 at request level, because it has no canary there', () => {
    const verdict = judge(CANARIES['CWE-918'], [observation({ body: 'anything at all' })], 'abc123');
    expect(verdict.verdict).toBe('inconclusive');
    expect(canaryRefusal('CWE-918')).toContain('function-level template');
  });
});

describe('CWE-502 deserialization', () => {
  const canary = CANARIES['CWE-502'];
  const token = 'abc12345';

  it('carries a pickle whose load runs a command, as a base64 value a cookie can hold', () => {
    const payload = canary.payloads(token)[0] ?? '';
    expect(payload).toMatch(/^[A-Za-z0-9_-]+={0,2}$/);
    // Padded to a multiple of four: Python's urlsafe_b64decode refuses otherwise.
    expect(payload.length % 4).toBe(0);
    const decoded = Buffer.from(payload, 'base64url').toString('latin1');
    expect(decoded.startsWith('cos\nsystem\n(')).toBe(true);
    expect(decoded).toContain(`printf ARNIKO_${token} >/tmp/arniko-${token}.txt`);
    expect(decoded.endsWith('tR.')).toBe(true);
  });

  it('proves when the unpickled command left its file, and never refutes', () => {
    expect(judge(canary, [observation({ created: [`/tmp/arniko-${token}.txt`] })], token).verdict).toBe('proven');
    const rejected = judge(canary, [observation({ body: 'Unpickling failed!' })], token);
    expect(rejected.verdict).toBe('inconclusive');
    expect(rejected.reason).toMatch(/can prove and cannot refute/);
  });
});
