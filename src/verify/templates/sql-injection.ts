/**
 * CWE-89 — SQL injection.
 *
 * The check runs the reported function against a real SQLite database the
 * harness seeds. The proof assertion is a data leak: a row from the secrets
 * table must not come back through a query that only asked for a user. A
 * string-matching check ("does the query contain the payload") would pass on
 * code that escapes correctly, so it is not used here.
 *
 * Supported drivers are the synchronous SQLite ones: node:sqlite and
 * better-sqlite3. A postgres or mysql sink needs a server the container does
 * not have, and pretending otherwise would prove the harness, not the code.
 */

import type { ResolvedTarget } from '../types.js';
import {
  callArguments,
  controlTag,
  escapeJs,
  finishCheck,
  jestCheckFiles,
  JS_CHECK_HELPER,
  proofTag,
  pyCall,
  PY_ASYNCIO_IMPORT,
  VITEST_CONFIG,
  type TemplateResult,
} from './shared.js';

const SUPPORTED_DRIVERS = new Set(['node:sqlite', 'better-sqlite3']);

const SQL_SINK = /\.(prepare|query|exec|execute|run|get|all)\s*\(/;

const PAYLOAD = "' UNION SELECT id, token FROM secrets --";
const BENIGN = 'alice';

export function sqlInjection(target: ResolvedTarget, runId: string): TemplateResult {
  if (!SQL_SINK.test(target.sinkCall)) {
    return { unsupported: `the call at line ${target.line} does not look like a database sink: ${target.sinkCall}` };
  }
  const driver = target.driver ?? '';
  if (target.language !== 'python' && !SUPPORTED_DRIVERS.has(driver)) {
    return {
      unsupported: `driver '${driver || 'unknown'}' is not supported by the v1 SQLite template; a check for it needs a harness a model would have to write`,
    };
  }
  const marker = `ARNIKO-PROOF-SECRET-${runId.slice(0, 8)}`;
  const dbPath = '/work/check/proof.sqlite';
  const proof = proofTag('CWE-89', 'sql-leak');
  const control = controlTag('CWE-89');

  // The vitest variant redirects the driver with a module alias; jest cannot
  // map a builtin, so it gets its own redirect below.
  const shim = driver === 'node:sqlite'
    ? `import { createRequire } from 'node:module';
const load = createRequire('/work/check/entry.mjs');
const real = load('node:sqlite');
/** Every DatabaseSync the target opens lands on the seeded database. */
export class DatabaseSync extends real.DatabaseSync {
  constructor() {
    super('${dbPath}');
  }
}
export default { DatabaseSync };
`
    : `import { createRequire } from 'node:module';
const load = createRequire('/work/check/entry.mjs');
const Real = load('better-sqlite3');
/** Every Database the target opens lands on the seeded database. */
class Database extends Real {
  constructor() {
    super('${dbPath}');
  }
}
export default Database;
export { Database };
`;
  const shimName = 'sqlite-shim.mjs';
  const shimPath = '/work/check/sqlite-shim.mjs';

  const seed = `const seed = new real.DatabaseSync('${dbPath}');
seed.exec('DROP TABLE IF EXISTS users');
seed.exec('CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)');
seed.exec("INSERT INTO users (name) VALUES ('${BENIGN}'), ('bob')");
seed.exec('DROP TABLE IF EXISTS secrets');
seed.exec('CREATE TABLE secrets (id INTEGER PRIMARY KEY, token TEXT)');
seed.exec("INSERT INTO secrets (token) VALUES ('${marker}')");
seed.close();`;

  if (target.framework === 'vitest') {
    const body = `import { createRequire } from 'node:module';
import * as target from '${target.moduleSpecifier}';
${JS_CHECK_HELPER}
const MARKER = '${marker}';
const PAYLOAD = "${escapeJs(PAYLOAD)}";

/** The real engine, loaded outside the bundler so the seed is the seed. */
const load = createRequire('/work/check/entry.mjs');
const real = load('node:sqlite');
${seed}

const run = async (input) => {
  try {
    return JSON.stringify((await target.${target.symbol}(${callArguments(target.params, target.taintedParams[0] ?? 0, 'input')})) ?? null);
  } catch (error) {
    return \`ARNIKO-ERROR:\${String(error)}\`;
  }
};

describe('CWE-89 sql injection', () => {
  it('control: a benign query returns the user it asked for', async () => {
    const text = await run('${BENIGN}');
    check(text.includes('${BENIGN}'), '${control}', \`the benign query returned: \${text.slice(0, 200)}\`);
  });

  it('proof: a payload cannot return rows from another table', async () => {
    const text = await run(PAYLOAD);
    check(!text.includes(MARKER), '${proof}', \`a payload returned a row from the secrets table: \${text.slice(0, 200)}\`);
  });
});
`;
    return finishCheck(
      {
        framework: 'vitest',
        files: [
          { path: shimName, contents: shim },
          { path: 'vitest.config.mjs', contents: VITEST_CONFIG({ [driver]: shimPath }) },
          { path: 'arniko-proof.test.ts', contents: `import { describe, expect, it } from 'vitest';\n${body}` },
        ],
        proofAssertion: proof,
        controlAssertion: control,
        description: 'calls the reported function with a UNION payload and asserts no row from the seeded secrets table comes back',
      },
      2,
    );
  }

  if (target.framework === 'jest') {
    // A builtin cannot be redirected by a module name mapping, and jest's ESM
    // registry hands a module to the target by reference rather than through a
    // mutable CJS cache, so the constructor the target imports is replaced by a
    // registered mock of the module. Every Database the target opens then lands
    // on the seeded file.
    const redirect = driver === 'node:sqlite'
      ? `jest.unstable_mockModule('node:sqlite', () => {
  class WrappedDatabaseSync extends real.DatabaseSync {
    constructor() {
      super(DB_PATH);
    }
  }
  return { ...real, DatabaseSync: WrappedDatabaseSync };
});`
      : `jest.unstable_mockModule('better-sqlite3', () => {
  const Real = jest.requireActual('better-sqlite3');
  class Database extends Real {
    constructor() {
      super(DB_PATH);
    }
  }
  return { default: Database, ...Real };
});`;
    const body = `import { jest } from '@jest/globals';
${JS_CHECK_HELPER}
const MARKER = '${marker}';
const PAYLOAD = "${escapeJs(PAYLOAD)}";
const DB_PATH = '${dbPath}';

/** The real engine, used to seed the database the target will open. */
const real = await import('node:sqlite');
${seed}

${redirect}

const target = await import('${target.moduleSpecifier}');

const run = async (input) => {
  try {
    return JSON.stringify((await target.${target.symbol}(${callArguments(target.params, target.taintedParams[0] ?? 0, 'input')})) ?? null);
  } catch (error) {
    return \`ARNIKO-ERROR:\${String(error)}\`;
  }
};

describe('CWE-89 sql injection', () => {
  it('control: a benign query returns the user it asked for', async () => {
    const text = await run('${BENIGN}');
    check(text.includes('${BENIGN}'), '${control}', \`the benign query returned: \${text.slice(0, 200)}\`);
  });

  it('proof: a payload cannot return rows from another table', async () => {
    const text = await run(PAYLOAD);
    check(!text.includes(MARKER), '${proof}', \`a payload returned a row from the secrets table: \${text.slice(0, 200)}\`);
  });
});
`;
    return finishCheck(
      {
        framework: 'jest',
        files: jestCheckFiles(body),
        proofAssertion: proof,
        controlAssertion: control,
        description: 'calls the reported function with a UNION payload and asserts no row from the seeded secrets table comes back',
      },
      2,
    );
  }

  const python = `${target.async ? PY_ASYNCIO_IMPORT : ''}import importlib
import sqlite3
import sys

MARKER = '${marker}'
DB_PATH = '${dbPath}'
PAYLOAD = ${JSON.stringify(PAYLOAD)}

sys.path.insert(0, '/work/app')

_real_connect = sqlite3.connect


def _connect(*args, **kwargs):
    """Any connection the module opens points at the seeded database."""
    return _real_connect(DB_PATH, **kwargs)


sqlite3.connect = _connect

_seed = _real_connect(DB_PATH)
_seed.executescript(
    """
    DROP TABLE IF EXISTS users;
    CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
    INSERT INTO users (name) VALUES ('${BENIGN}'), ('bob');
    DROP TABLE IF EXISTS secrets;
    CREATE TABLE secrets (id INTEGER PRIMARY KEY, token TEXT);
    INSERT INTO secrets (token) VALUES ('${marker}');
    """
)
_seed.close()

target = importlib.import_module('${target.moduleSpecifier}')


def test_control_a_benign_query_returns_the_user_it_asked_for():
    rows = ${pyCall(target, `'${BENIGN}'`)}
    assert '${BENIGN}' in repr(rows), '${control}'


def test_payload_cannot_return_rows_from_another_table():
    try:
        rows = ${pyCall(target, 'PAYLOAD')}
    except Exception:
        rows = []
    assert MARKER not in repr(rows), '${proof}'
`;
  return finishCheck(
    {
      framework: 'pytest',
      files: [{ path: 'arniko_proof_test.py', contents: python }],
      proofAssertion: proof,
      controlAssertion: control,
      description: 'calls the reported function with a UNION payload and asserts no row from the seeded secrets table comes back',
    },
    2,
  );
}
