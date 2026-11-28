/**
 * CWE-78 — OS command injection.
 *
 * The proof is a command that ran: the payload appends a shell command that
 * touches a file inside the writable scratch mount, and the check asserts the
 * file is absent. Nothing is mocked — the container really executes whatever
 * the target hands the shell, which is why the container has no network.
 *
 * Code that passes arguments as an array (execFile, spawn without a shell)
 * cannot be injected this way, and the check correctly reports no effect.
 */

import type { ResolvedTarget } from '../types.js';
import {
  callArguments,
  controlTag,
  escapeJs,
  finishCheck,
  JEST_CONFIG,
  JS_CHECK_HELPER,
  proofTag,
  pyCall,
  PY_ASYNCIO_IMPORT,
  toCommonJs,
  VITEST_CONFIG,
  type TemplateResult,
} from './shared.js';

const COMMAND_SINK = /\b(exec\w*|spawn\w*|system|popen|Popen|call|check_output|check_call|run)\s*\(/;
const MARKER_FILE = '/work/check/command-executed';

export function commandInjection(target: ResolvedTarget, runId: string): TemplateResult {
  if (!COMMAND_SINK.test(target.sinkCall)) {
    return { unsupported: `the call at line ${target.line} does not look like a process or shell sink: ${target.sinkCall}` };
  }
  const marker = `${MARKER_FILE}-${runId.slice(0, 8)}`;
  const payload = `; touch ${marker} #`;
  const proof = proofTag('CWE-78', 'command-executed');
  const control = controlTag('CWE-78');

  if (target.framework === 'vitest' || target.framework === 'jest') {
    const body = `import { existsSync } from 'node:fs';
import * as target from '${target.moduleSpecifier}';
${JS_CHECK_HELPER}
const MARKER = '${marker}';
const PAYLOAD = "${escapeJs(payload)}";

const call = async (input) => {
  try {
    await target.${target.symbol}(${callArguments(target.params, target.taintedParams[0] ?? 0, 'input')});
    return '';
  } catch (error) {
    return String(error);
  }
};

describe('CWE-78 command injection', () => {
  it('control: a benign argument is handled without running anything extra', async () => {
    const failure = await call('.');
    check(failure === '', '${control}', \`the benign call threw: \${failure}\`);
    check(!existsSync(MARKER), '${control}', 'a benign call created the marker file');
  });

  it('proof: the payload does not run a command of its own', async () => {
    // A target that rejects the argument is the safe outcome; only the marker counts.
    await call(PAYLOAD);
    check(!existsSync(MARKER), '${proof}', \`the payload ran a shell command and created \${MARKER}\`);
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
        description: 'calls the reported function with a shell metacharacter payload and asserts the marker command never ran',
      },
      2,
    );
  }

  const python = `${target.async ? PY_ASYNCIO_IMPORT : ''}import importlib
import os
import sys

MARKER = '${marker}'
PAYLOAD = ${JSON.stringify(payload)}

sys.path.insert(0, '/work/app')
target = importlib.import_module('${target.moduleSpecifier}')


def test_control_a_benign_argument_runs_nothing_extra():
    failed = False
    try:
        ${pyCall(target, "'.'")}
    except Exception:
        failed = True
    assert not failed, '${control}'
    assert not os.path.exists(MARKER), '${control}'


def test_payload_does_not_run_a_command_of_its_own():
    try:
        ${pyCall(target, 'PAYLOAD')}
    except Exception:
        pass
    assert not os.path.exists(MARKER), '${proof}'
`;
  return finishCheck(
    {
      framework: 'pytest',
      files: [{ path: 'arniko_proof_test.py', contents: python }],
      proofAssertion: proof,
      controlAssertion: control,
      description: 'calls the reported function with a shell metacharacter payload and asserts the marker command never ran',
    },
    2,
  );
}
