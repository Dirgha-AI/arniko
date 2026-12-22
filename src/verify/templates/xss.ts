/**
 * CWE-79 — reflected cross-site scripting.
 *
 * The proof is containment of the raw tag in the response, never the presence
 * of a marker. HTML-escaping keeps an alphanumeric marker intact, so a check
 * that looked for the marker would call escaped output vulnerable; the payload
 * is therefore a tag whose id is unique per run, and the assertion fails only
 * when that exact tag comes back unescaped.
 *
 * A call that throws or returns no string is not a refutation. Nothing reached
 * a response, so the check has no answer and says so as an untagged failure,
 * which the verifier reads as `inconclusive`.
 */

import type { ResolvedTarget } from '../types.js';
import {
  callArguments,
  controlTag,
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

/**
 * What an output sink looks like: a value written into a response, a page or
 * a document. Deliberately broad on the write verbs and narrow on everything
 * else, because the sink only decides whether a check can be generated at all
 * — the payload's containment decides the verdict.
 */
const OUTPUT_SINK = /\b(return|send|write|end|render|html|innerHTML|outerHTML|document\.write|jsonify|make_response|respond|HttpResponse|Response)\b/i;

const BENIGN = 'arniko-control';

/**
 * The one parameter the check may poison, or a refusal.
 *
 * The probe resolves exactly one tainted parameter or refuses, so reaching a
 * template with anything else means the target was built by hand. Guessing
 * index 0 there would generate a check for a parameter the code never showed
 * reaches the sink.
 */
function taintedIndex(target: ResolvedTarget): number | null {
  return target.taintedParams.length === 1 ? (target.taintedParams[0] ?? null) : null;
}

export function xss(target: ResolvedTarget, runId: string): TemplateResult {
  if (!OUTPUT_SINK.test(target.sinkCall)) {
    return { unsupported: `the call at line ${target.line} does not look like an output sink: ${target.sinkCall}` };
  }
  const index = taintedIndex(target);
  if (index === null) {
    return { unsupported: `the sink at line ${target.line} does not name exactly one tainted parameter (${target.taintedParams.join(', ') || 'none'}), so the payload has no place to go` };
  }
  const token = runId.slice(0, 8);
  // No attribute: escaping any of `<`, `>` neutralises it, while a payload that
  // relies on a quote would be called escaped when only the quote was encoded.
  const payload = `<b>arniko-${token}</b>`;
  const proof = proofTag('CWE-79', 'unescaped-response');
  const control = controlTag('CWE-79');
  // The payload is data, so it is quoted rather than pasted: a tag in a
  // template literal would be interpolated by the generated file.
  const payloadLiteral = JSON.stringify(payload);

  if (target.framework === 'vitest' || target.framework === 'jest') {
    const body = `import * as target from '${target.moduleSpecifier}';
${JS_CHECK_HELPER}
const PAYLOAD = ${payloadLiteral};

/** The response as a string, or null when the call threw or returned none. */
const respond = async (value) => {
  try {
    const answer = await target.${target.symbol}(${callArguments(target.params, index, 'value')});
    return typeof answer === 'string' ? answer : null;
  } catch {
    return null;
  }
};

describe('CWE-79 reflected cross-site scripting', () => {
  it('control: a benign value is reflected in a response', async () => {
    const response = await respond('${BENIGN}');
    check(response !== null, '${control}', 'the benign call threw or returned no string response');
    check(response !== null && response.includes('${BENIGN}'), '${control}', \`the benign value never reached the response: \${String(response).slice(0, 200)}\`);
  });

  it('proof: the payload is not reflected unescaped', async () => {
    const response = await respond(PAYLOAD);
    if (response === null) {
      // Untagged on purpose: no response means the value was never written
      // anywhere, which is neither a proof nor a refutation.
      throw new Error('no response arrived for the payload: the call threw or returned no string, so the check cannot say whether it was escaped');
    }
    const at = response.indexOf(PAYLOAD);
    if (at === -1 && !response.includes('arniko-${token}')) {
      // Arrival, not effect: a response that dropped the value entirely was
      // not tested for escaping, so it is inconclusive rather than a refutation.
      throw new Error('the payload never appeared in the response, escaped or not: the value was dropped before the page, so the check cannot say whether it was escaped');
    }
    check(at === -1, '${proof}', \`the response carried the payload unescaped at \${at}: \${response.slice(Math.max(0, at - 40), at + PAYLOAD.length + 40)}\`);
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
        description: `calls ${target.symbol} with a unique tag payload in '${target.params[index]}' and asserts the response does not contain it unescaped`,
      },
      2,
    );
  }

  const python = `${target.async ? PY_ASYNCIO_IMPORT : ''}import importlib
import sys

PAYLOAD = ${JSON.stringify(payload)}
BENIGN = '${BENIGN}'

sys.path.insert(0, '/work/app')
target = importlib.import_module('${target.moduleSpecifier}')


def respond(value):
    """The response as a string, or None when the call raised or returned none."""
    try:
        answer = ${pyCall(target, 'value')}
    except Exception:
        return None
    return answer if isinstance(answer, str) else None


def test_control_a_benign_value_is_reflected_in_a_response():
    response = respond(BENIGN)
    assert response is not None, '${control}'
    assert BENIGN in response, '${control}'


def test_proof_the_payload_is_not_reflected_unescaped():
    response = respond(PAYLOAD)
    assert response is not None, 'no response arrived for the payload: the call raised or returned no string, so the check cannot say whether it was escaped'
    assert PAYLOAD in response or 'arniko-${token}' in response, 'the payload never appeared in the response, escaped or not: the value was dropped before the page, so the check cannot say whether it was escaped'
    assert PAYLOAD not in response, '${proof}'
`;
  return finishCheck(
    {
      framework: 'pytest',
      files: [{ path: 'arniko_proof_test.py', contents: python }],
      proofAssertion: proof,
      controlAssertion: control,
      description: `calls ${target.symbol} with a unique tag payload in '${target.params[index]}' and asserts the response does not contain it unescaped`,
    },
    2,
  );
}
