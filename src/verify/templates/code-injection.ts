/**
 * CWE-95 — code injection through eval and friends.
 *
 * The proof is execution: the payload sets a global the harness then looks
 * for. A check that instead looked for the substring "eval" in the source
 * would prove nothing about the payload, so the effect is the only signal.
 */

import type { ResolvedTarget } from '../types.js';
import {
  controlTag,
  escapeJs,
  finishCheck,
  JEST_CONFIG,
  jsCall,
  JS_CHECK_HELPER,
  proofTag,
  pyCall,
  PY_ASYNCIO_IMPORT,
  toCommonJs,
  VITEST_CONFIG,
  type TemplateResult,
} from './shared.js';

const CODE_SINK = /\b(eval|Function|runInThisContext|runInNewContext|runInContext|compile|exec)\s*\(/;

const JS_PAYLOAD = "globalThis.__arnikoProof = 'executed'";
const PY_PAYLOAD = "setattr(__import__('os'), 'ARNIKO_PROOF', 'executed')";

export function codeInjection(target: ResolvedTarget, _runId: string): TemplateResult {
  if (!CODE_SINK.test(target.sinkCall)) {
    return { unsupported: `the call at line ${target.line} does not look like a dynamic-code sink: ${target.sinkCall}` };
  }
  const proof = proofTag('CWE-95', 'code-executed');
  const control = controlTag('CWE-95');

  if (target.framework === 'vitest' || target.framework === 'jest') {
    const body = `import * as target from '${target.moduleSpecifier}';
${JS_CHECK_HELPER}
const PROOF_GLOBAL = '__arnikoProof';
const PAYLOAD = "${escapeJs(JS_PAYLOAD)}";

delete globalThis[PROOF_GLOBAL];

describe('CWE-95 code injection', () => {
  it('control: a benign expression is evaluated without throwing', async () => {
    let failure = '';
    try {
      ${jsCall(target, "'1+1'")};
    } catch (error) {
      failure = String(error);
    }
    check(failure === '', '${control}', \`the benign call threw: \${failure}\`);
    check(globalThis[PROOF_GLOBAL] === undefined, '${control}', 'a benign call set the marker');
  });

  it('proof: the payload does not execute', async () => {
    try {
      ${jsCall(target, 'PAYLOAD')};
    } catch {
      // Rejecting the payload is the safe outcome.
    }
    check(
      globalThis[PROOF_GLOBAL] === undefined,
      '${proof}',
      \`the payload executed and set globalThis.\${PROOF_GLOBAL} = \${String(globalThis[PROOF_GLOBAL])}\`,
    );
  });
});
`;
    const files =
      target.framework === 'vitest'
        ? [
            { path: 'vitest.config.mjs', contents: VITEST_CONFIG({}) },
            { path: 'arniko-proof.test.ts', contents: `import { describe, expect, it } from 'vitest';\n${body}` },
          ]
        : [
            { path: 'jest.config.cjs', contents: JEST_CONFIG({}) },
            { path: 'arniko-proof.test.js', contents: toCommonJs(body) },
          ];
    return finishCheck(
      {
        framework: target.framework,
        files,
        proofAssertion: proof,
        controlAssertion: control,
        description: 'calls the reported function with a statement payload and asserts it never ran',
      },
      2,
    );
  }

  const python = `${target.async ? PY_ASYNCIO_IMPORT : ''}import importlib
import os
import sys

PAYLOAD = ${JSON.stringify(PY_PAYLOAD)}

sys.path.insert(0, '/work/app')
target = importlib.import_module('${target.moduleSpecifier}')


def test_control_a_benign_expression_is_evaluated():
    failed = False
    try:
        ${pyCall(target, "'1+1'")}
    except Exception:
        failed = True
    assert not failed, '${control}'
    assert not hasattr(os, 'ARNIKO_PROOF'), '${control}'


def test_payload_does_not_execute():
    try:
        ${pyCall(target, 'PAYLOAD')}
    except Exception:
        pass
    assert not hasattr(os, 'ARNIKO_PROOF'), '${proof}'
`;
  return finishCheck(
    {
      framework: 'pytest',
      files: [{ path: 'arniko_proof_test.py', contents: python }],
      proofAssertion: proof,
      controlAssertion: control,
      description: 'calls the reported function with a statement payload and asserts it never ran',
    },
    2,
  );
}
