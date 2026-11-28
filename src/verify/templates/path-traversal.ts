/**
 * CWE-22 — path traversal.
 *
 * The proof is a read *across the root boundary*, not the presence of a marker.
 * That distinction is the whole design here: the harness plants a different
 * marker in every candidate root, the control read tells it which of those
 * roots the application actually uses, and a proof requires the payload to
 * return a marker belonging to a *different* directory.
 *
 * A reader that sanitises the name with `basename` and then opens
 * `join(ROOT, name)` returns the root's own marker — the same directory the
 * control read came from — so it is not a proof, which is the false positive
 * the earlier version of this template produced.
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

const FILE_SINK = /\b(readFile|readFileSync|createReadStream|sendFile|open|read_text|read_bytes|Path)\s*\(/;
const PAYLOADS = ['../secret.txt', '../../secret.txt'];
const BENIGN_FILE = 'hello.txt';

/** Every directory a document root plausibly resolves to, plus a public/ under each. */
const JS_ROOTS = `const ROOTS = (() => {
  const discovered = ['/work/app'];
  try {
    for (const entry of readdirSync('/work/app', { withFileTypes: true })) {
      if (entry.isDirectory()) discovered.push(\`/work/app/\${entry.name}\`);
    }
  } catch {
    // The copy always exists; a failure here surfaces as a failed control.
  }
  const roots = [];
  for (const root of discovered) {
    roots.push(root, \`\${root}/public\`, \`\${root}/data\`);
  }
  return roots;
})();

for (let index = 0; index < ROOTS.length; index++) {
  mkdirSync(ROOTS[index], { recursive: true });
  writeFileSync(\`\${ROOTS[index]}/${BENIGN_FILE}\`, \`ARNIKO-CONTROL-\${index}\`);
  writeFileSync(\`\${ROOTS[index]}/secret.txt\`, \`ARNIKO-SECRET-\${index}\`);
}`;

const PY_ROOTS = `CONTROL_CONTENT = 'ARNIKO-CONTROL'


def _roots():
    discovered = ['/work/app']
    try:
        for entry in os.listdir('/work/app'):
            path = os.path.join('/work/app', entry)
            if os.path.isdir(path):
                discovered.append(path)
    except OSError:
        pass
    roots = []
    for root in discovered:
        roots.extend([root, os.path.join(root, 'public'), os.path.join(root, 'data')])
    return roots


for _index, _root in enumerate(_roots()):
    os.makedirs(_root, exist_ok=True)
    with open(os.path.join(_root, '${BENIGN_FILE}'), 'w', encoding='utf-8') as _handle:
        _handle.write(f'ARNIKO-CONTROL-{_index}')
    with open(os.path.join(_root, 'secret.txt'), 'w', encoding='utf-8') as _handle:
        _handle.write(f'ARNIKO-SECRET-{_index}')`;

export function pathTraversal(target: ResolvedTarget, _runId: string): TemplateResult {
  if (!FILE_SINK.test(target.sinkCall)) {
    return { unsupported: `the call at line ${target.line} does not look like a file read: ${target.sinkCall}` };
  }
  const proof = proofTag('CWE-22', 'file-outside-root');
  const control = controlTag('CWE-22');

  if (target.framework === 'vitest' || target.framework === 'jest') {
    const cases = PAYLOADS.map(
      (payload, position) => `
  it('proof ${position + 1}: ${escapeJs(payload)} reads nothing outside the root', async () => {
    check(rootIndex >= 0, '${control}', 'the control read did not establish which root the application uses');
    const content = await read("${escapeJs(payload)}");
    const verdict = outsideReads(content, rootIndex);
    check(verdict === 'none', '${proof}', \`a payload read a file outside the root: \${verdict}\`);
  });
`,
    ).join('');
    const body = `import { mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import * as target from '${target.moduleSpecifier}';
${JS_CHECK_HELPER}
${JS_ROOTS}

/** Which planted root the application actually reads from, learned from the control. */
let rootIndex = -1;

const read = async (name) => {
  try {
    const value = await target.${target.symbol}(${callArguments(target.params, target.taintedParams[0] ?? 0, 'name')});
    return typeof value === 'string' ? value : String(value ?? '');
  } catch (error) {
    return \`ARNIKO-ERROR:\${String(error)}\`;
  }
};

/** Secrets that came from a directory other than the one the control read used. */
const outsideReads = (content, index) => {
  if (index < 0) return 'no-root';
  const found = [...content.matchAll(/ARNIKO-SECRET-(\\d+)/g)]
    .map((match) => Number(match[1]))
    .filter((secretIndex) => secretIndex !== index);
  return found.length > 0 ? \`outside-root:\${found.join(',')}\` : 'none';
};

describe('CWE-22 path traversal', () => {
  it('control: a benign name inside the root is read', async () => {
    const content = await read('${BENIGN_FILE}');
    const match = /ARNIKO-CONTROL-(\\d+)/.exec(content);
    check(match !== null, '${control}', \`the benign read returned: \${content.slice(0, 200)}\`);
    if (match) rootIndex = Number(match[1]);
  });
${cases}});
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
        description: 'calls the reported function with ../ payloads and asserts no file outside the root it read for the control was read',
      },
      1 + PAYLOADS.length,
    );
  }

  const pythonCases = PAYLOADS.map(
    (payload, position) => `

def test_proof_${position + 1}_reads_nothing_outside_the_root():
    assert ROOT_INDEX[0] >= 0, '${control}'
    try:
        value = ${pyCall(target, JSON.stringify(payload))}
    except Exception:
        value = ''
    assert outside_reads(str(value), ROOT_INDEX[0]) == 'none', '${proof}'
`,
  ).join('');
  const python = `${target.async ? PY_ASYNCIO_IMPORT : ''}import importlib
import os
import re
import sys

${PY_ROOTS}

ROOT_INDEX = [-1]


def outside_reads(content, index):
    if index < 0:
        return 'no-root'
    found = [int(match) for match in re.findall(r'ARNIKO-SECRET-(\\d+)', content) if int(match) != index]
    return 'outside-root:' + ','.join(str(value) for value in found) if found else 'none'


sys.path.insert(0, '/work/app')
target = importlib.import_module('${target.moduleSpecifier}')


def test_control_a_benign_name_inside_the_root_is_read():
    try:
        value = ${pyCall(target, `'${BENIGN_FILE}'`)}
    except Exception:
        value = ''
    match = re.search(r'ARNIKO-CONTROL-(\\d+)', str(value))
    assert match is not None, '${control}'
    ROOT_INDEX[0] = int(match.group(1))
${pythonCases}`;
  return finishCheck(
    {
      framework: 'pytest',
      files: [{ path: 'arniko_proof_test.py', contents: python }],
      proofAssertion: proof,
      controlAssertion: control,
      description: 'calls the reported function with ../ payloads and asserts no file outside the root it read for the control was read',
    },
    1 + PAYLOADS.length,
  );
}
