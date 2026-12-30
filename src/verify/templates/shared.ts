/**
 * Shared template helpers.
 *
 * Every generated check has the same two-assertion shape:
 *
 *   control — a benign call reaches the sink and answers normally. If this
 *             fails, the harness is wired wrong and the run is inconclusive.
 *   proof   — the payload must NOT produce the effect. When this fails, the
 *             effect happened and the run is a proof.
 *
 * Generated code is plain JavaScript that is also valid TypeScript, so the same
 * check runs under vitest, under jest with a TypeScript project, and under jest
 * with a JavaScript one. Every call is awaited: an async target that is not
 * awaited returns a promise, its body never runs, and every assertion would
 * pass on nothing.
 *
 * Arguments carry machine tags so the runner reads the verdict from the
 * assertion that failed, not from the exit code: a check that fails to compile
 * also exits non-zero, and that is not a proof.
 */

import type { GeneratedCheck, ResolvedTarget, SupportedCwe } from '../types.js';

export const CONTROL_TAG = 'ARNIKO_CONTROL';
export const PROOF_TAG = 'ARNIKO_PROOF';

export function controlTag(cwe: SupportedCwe): string {
  return `${CONTROL_TAG}:${cwe.toLowerCase()}:baseline`;
}

export function proofTag(cwe: SupportedCwe, id: string): string {
  return `${PROOF_TAG}:${cwe.toLowerCase()}:${id}`;
}

/**
 * Argument list for the call under test: the payload goes into the tainted
 * parameter and the rest get a benign empty string. Parameters typed as
 * numbers or handles are not filled correctly, which is why the control
 * assertion exists — a wrong fill shows up as a failed control, not a proof.
 */
export function callArguments(params: string[], taintedIndex: number, payloadExpression: string): string {
  return params.map((_, index) => (index === taintedIndex ? payloadExpression : "''")).join(', ');
}

export function escapeJs(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'")
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/** The call, awaited so an async target actually executes. */
export function jsCall(target: ResolvedTarget, payloadExpression: string): string {
  return `await target.${target.symbol}(${callArguments(target.params, target.taintedParams[0] ?? 0, payloadExpression)})`;
}

/** The call for a pytest module: async targets are driven through asyncio. */
export function pyCall(target: ResolvedTarget, payloadExpression: string): string {
  const call = `target.${target.symbol}(${callArguments(target.params, target.taintedParams[0] ?? 0, payloadExpression)})`;
  return target.async ? `asyncio.run(${call})` : call;
}

export const PY_ASYNCIO_IMPORT = 'import asyncio\n';

export const VITEST_CONFIG = (aliases: Record<string, string>): string => `import { defineConfig } from 'vitest/config';

export default defineConfig({
  root: '/work/check',
  cacheDir: '/tmp/vite-cache',
  resolve: { alias: ${JSON.stringify(aliases, null, 2)} },
  server: { fs: { allow: ['/work', '/deps'] } },
  test: {
    include: ['arniko-proof.test.*s'],
    environment: 'node',
    globals: false,
  },
});
`;

/**
 * Jest reads its report from `--json --outputFile` on the command line, not
 * from the config file, so the runner passes them.
 *
 * The generated check is CommonJS (`require`), because jest's runtime is
 * CommonJS unless a project opts into ESM, and a file nothing transforms
 * cannot parse an `import`. ts-jest compiles both the check and an ESM target
 * — `.js` included, through `allowJs` — so one transform covers every shape.
 */
export const JEST_CONFIG = (moduleNameMapper: Record<string, string>): string => `module.exports = {
  rootDir: '/work/check',
  roots: ['/work/check'],
  testMatch: ['**/arniko-proof.test.mjs'],
  testEnvironment: 'node',
  cacheDirectory: '/tmp/jest-cache',
  extensionsToTreatAsEsm: ['.ts'],
  moduleFileExtensions: ['mjs', 'js', 'ts', 'json'],
  transform: { '^.+\\\\.ts$': '/work/check/arniko-strip-types.cjs' },
  moduleNameMapper: ${JSON.stringify(moduleNameMapper, null, 2)},
};
`;

/**
 * The transformer the jest check runs a TypeScript target through: types out,
 * nothing else.
 *
 * ts-jest cannot drive TypeScript 7 — that release has no JavaScript compiler
 * API, which is the only thing ts-jest knows how to call — so a check
 * transformed by it fails before a single assertion runs. Node can strip the
 * types itself, and the sandbox's Node is new enough to do it, so the check
 * asks Node and leaves module loading alone: the target stays an ES module,
 * which is what the file was written as.
 *
 * jest runs a `__dirname` out of the module wrapper it no longer provides, and
 * the fixtures that read a file from disk use it, so the wrapper's two names are
 * restored from `import.meta.url`.
 */
export const JEST_STRIP_TYPES = `const { stripTypeScriptTypes } = require('node:module');

const CJS_NAMES = [
  "import { fileURLToPath as __arnikoFile } from 'node:url';",
  "import { dirname as __arnikoDir } from 'node:path';",
  'const __filename = __arnikoFile(import.meta.url);',
  'const __dirname = __arnikoDir(__filename);',
  '',
].join('\\n');

module.exports = {
  process(source, filename) {
    const code = stripTypeScriptTypes(source, { mode: 'transform', sourceUrl: filename });
    return { code: CJS_NAMES + code };
  },
};
`;

/**
 * The files the jest variant of a check is made of: a config, the transformer it
 * names, and the check itself as an ES module. `describe` and `it` are not
 * globals under jest's ESM runtime, so the check imports them.
 */
export function jestCheckFiles(body: string, moduleNameMapper: Record<string, string> = {}): Array<{
  path: string;
  contents: string;
}> {
  return [
    { path: 'jest.config.cjs', contents: JEST_CONFIG(moduleNameMapper) },
    { path: 'arniko-strip-types.cjs', contents: JEST_STRIP_TYPES },
    { path: 'arniko-proof.test.mjs', contents: `import { describe, it } from '@jest/globals';\n${body}` },
  ];
}

/**
 * The assertion helper the generated JavaScript uses.
 *
 * Neither framework's `expect` is available in both: vitest takes a message
 * argument and jest does not. A tag that only one framework can carry is a
 * verdict that only one framework can report, so the check throws its own error
 * with the tag in the message and the runner reads it from there.
 */
export const JS_CHECK_HELPER = `const check = (condition, tag, detail) => {
  if (!condition) throw new Error(detail ? \`\${tag}: \${detail}\` : tag);
};
`;

/** Attach the shared fields every generated check carries. */
export function finishCheck(
  base: Omit<GeneratedCheck, 'minAssertions'>,
  assertions: number,
): GeneratedCheck {
  return { ...base, minAssertions: assertions };
}

export type TemplateResult = GeneratedCheck | { unsupported: string };
