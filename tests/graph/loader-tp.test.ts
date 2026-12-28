/**
 * SANC-408: preserve the #66 loader true positive fixture.
 *
 * The 101-repository fleet study recorded one genuine true positive removed by
 * the reachability change: `langchain_core.load.load` in promptise-com/Foundry,
 * removed with the bare `load(...)` sink. The fixture under
 * `tests/fixtures/reachability/loader-tp/` keeps the exact pre shape. This test
 * pins the call record the parser produces for it and records the current sink
 * verdict, so a reachability correction that re-includes the dotted callee
 * updates this expectation instead of losing the identity.
 */

import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parsePyFile } from '../../src/graph/parse/python.js';
import { createSinkMatcher } from '../../src/graph/sinks.js';

const FIXTURE = fileURLToPath(new URL('../fixtures/reachability/loader-tp/app.py', import.meta.url));

describe('the #66 loader true positive fixture', () => {
  it('records the dotted langchain_core.load.load call', async () => {
    const source = readFileSync(FIXTURE, 'utf8');
    const parsed = await parsePyFile('app.py', source);
    const call = parsed.calls.find((entry) => entry.calleeText === 'langchain_core.load.load');
    expect(call, 'the fixture must keep the langchain_core.load.load call').toBeTruthy();
    const expectedLine = source.split('\n').findIndex((line) => line.includes('langchain_core.load.load(payload)')) + 1;
    expect(call?.line).toBe(expectedLine);
  });

  it('records the current sink verdict for the dotted callee', async () => {
    const parsed = await parsePyFile('app.py', readFileSync(FIXTURE, 'utf8'));
    const call = parsed.calls.find((entry) => entry.calleeText === 'langchain_core.load.load');
    const matcher = createSinkMatcher({ lang: 'py', imports: parsed.imports });
    // The bare `load(...)` sink was removed in #66. The dotted callee is not in
    // the Python deserialization table yet: this is the recorded loss the
    // fixture preserves, not a claim that the call is safe.
    expect(matcher(call?.calleeText ?? '', call?.root ?? '', call?.prop ?? null)).toBeNull();
  });
});
