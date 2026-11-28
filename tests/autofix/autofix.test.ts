/**
 * What the autofix engine proves, class by class.
 *
 * The shape of every case is the same, and it is the shape that stops this
 * engine from being another false-clean: a vulnerable file and its corrected
 * twin sit side by side. The vulnerable file must produce a patch, and the
 * patched text must contain no site the recipe recognises. The twin must be left
 * alone, which is tested from both ends — the recipe finds nothing in it, and the
 * engine returns no patch for it.
 *
 * A third group is the refusals. Each one is a site that a naive fixer would
 * rewrite and this one will not, so each is asserted on its reason and not just
 * on its status.
 */

import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ScanFinding } from '../../src/types/index.js';
import { autofixFindings, AUTOFIX_RECIPES } from '../../src/autofix/index.js';
import { parseSource } from '../../src/autofix/source.js';
import type { AutofixLanguage, AutofixRecipe, RecipeContext, RecipeMatch } from '../../src/autofix/types.js';

const FIXTURES = join(__dirname, 'fixtures');

function findingAt(file: string, line: number, ruleId: string, cwe: string, id = 'f1'): ScanFinding {
  return {
    id,
    tool: 'opengrep',
    severity: 'high',
    title: 'planted',
    description: 'planted for the autofix test',
    ruleId,
    cwe,
    location: { file, line },
  };
}

/** Every site a recipe recognises in a file, with the finding line set to 1. */
async function matchesIn(recipe: AutofixRecipe, file: string): Promise<RecipeMatch[]> {
  const text = readFileSync(join(FIXTURES, file), 'utf8');
  const parsed = await parseSource(file, text);
  if (!parsed.ok) throw new Error(`fixture ${file} did not parse: ${parsed.reason}`);
  const language = (file.endsWith('.py') ? 'py' : file.endsWith('.ts') ? 'ts' : 'js') as AutofixLanguage;
  const ctx: RecipeContext = {
    line: 1,
    finding: findingAt(file, 1, '', ''),
    text,
    root: parsed.root,
    lineStarts: parsed.lineStarts,
    language,
  };
  return recipe.visit(ctx);
}

function recipeById(id: string): AutofixRecipe {
  const recipe = AUTOFIX_RECIPES.find((candidate) => candidate.id === id);
  if (!recipe) throw new Error(`no recipe ${id}`);
  return recipe;
}

interface Case {
  /** Directory under `tests/autofix/fixtures`. */
  dir: string;
  language: 'py' | 'js';
  recipeId: string;
  ruleId: string;
  cwe: string;
  /** The 1-based line the scanner would report. */
  line: number;
  /** A phrase the patched text must contain. */
  becomes: string;
  /** Further phrases the patch must carry, such as the import it adds. */
  alsoContains?: string[];
}

const CASES: Case[] = [
  {
    dir: 'deserialization',
    language: 'py',
    recipeId: 'arniko.autofix.deserialization',
    ruleId: 'arniko.deserialization.python',
    cwe: 'CWE-502',
    line: 5,
    becomes: 'yaml.safe_load(raw)',
  },
  {
    dir: 'deserialization',
    language: 'js',
    recipeId: 'arniko.autofix.deserialization',
    ruleId: 'arniko.deserialization.javascript',
    cwe: 'CWE-502',
    line: 4,
    becomes: 'JSON.parse(body.session)',
  },
  {
    dir: 'weaken-hash',
    language: 'py',
    recipeId: 'arniko.autofix.weak-hash',
    ruleId: 'arniko.weak-crypto.python',
    cwe: 'CWE-327',
    line: 5,
    becomes: 'hashlib.sha256(payload)',
  },
  {
    dir: 'weaken-hash',
    language: 'js',
    recipeId: 'arniko.autofix.weak-hash',
    ruleId: 'arniko.weak-crypto.hash.javascript',
    cwe: 'CWE-328',
    line: 4,
    becomes: "createHash('sha256')",
  },
  {
    dir: 'hardcoded-credential',
    language: 'py',
    recipeId: 'arniko.autofix.hardcoded-credential',
    ruleId: 'arniko.hardcoded-credentials.python',
    cwe: 'CWE-798',
    line: 5,
    becomes: 'db_password = os.environ["ARNIKO_DB_PASSWORD"]',
  },
  {
    dir: 'hardcoded-credential',
    language: 'js',
    recipeId: 'arniko.autofix.hardcoded-credential',
    ruleId: 'arniko.hardcoded-credentials.javascript',
    cwe: 'CWE-798',
    line: 2,
    becomes: 'const apiKey = process.env.ARNIKO_API_KEY;',
  },
  {
    dir: 'shell-true',
    language: 'py',
    recipeId: 'arniko.autofix.shell-true',
    ruleId: 'arniko.command-injection.python',
    cwe: 'CWE-78',
    line: 5,
    becomes: 'subprocess.check_output(["git", "status", "--short"])',
  },
  {
    dir: 'shell-true',
    language: 'js',
    recipeId: 'arniko.autofix.shell-true',
    ruleId: 'arniko.command-injection.javascript',
    cwe: 'CWE-78',
    line: 4,
    becomes: "spawnSync('git', ['status', '--short'])",
  },
  {
    dir: 'temp-file',
    language: 'py',
    recipeId: 'arniko.autofix.insecure-temp-file',
    ruleId: 'bandit.B306',
    cwe: 'CWE-377',
    line: 5,
    becomes: '_arniko_fd, path = tempfile.mkstemp(suffix=".json")',
    alsoContains: ['import os', 'os.close(_arniko_fd)'],
  },
];

describe('a vulnerable fixture becomes clean', () => {
  for (const testCase of CASES) {
    const file = `${testCase.dir}/vulnerable.${testCase.language}`;

    it(`${testCase.dir} (${testCase.language}) is patched, and the patched file holds no site the recipe knows`, async () => {
      const report = await autofixFindings([findingAt(file, testCase.line, testCase.ruleId, testCase.cwe)], { root: FIXTURES });

      expect(report.summary.patched).toBe(1);
      expect(report.summary.considered).toBe(1);
      expect(report.complete).toBe(true);

      const patch = report.patches[0];
      if (!patch) throw new Error('no patch produced');
      expect(patch.file).toBe(file);
      expect(patch.appliedBy[0]?.recipeId).toBe(testCase.recipeId);
      expect(patch.appliedBy[0]?.ruleId).toBe(testCase.ruleId);
      expect(patch.diff).toContain(testCase.becomes);
      for (const phrase of testCase.alsoContains ?? []) expect(patch.diff).toContain(phrase);

      // The evidence that the file is clean is the recipe re-reading the
      // patched text, not a substring search over the diff.
      const patched = applyPatchToText(file, patch.diff);
      const recipe = recipeById(testCase.recipeId);
      const parsed = await parseSource(file, patched);
      expect(parsed.ok).toBe(true);
      if (!parsed.ok) return;
      const ctx: RecipeContext = {
        line: 1,
        finding: findingAt(file, 1, '', ''),
        text: patched,
        root: parsed.root,
        lineStarts: parsed.lineStarts,
        language: testCase.language,
      };
      expect(recipe.visit(ctx)).toHaveLength(0);
    });
  }
});

describe('the safe twin is untouched', () => {
  for (const testCase of CASES) {
    const safe = `${testCase.dir}/safe.${testCase.language}`;

    it(`${testCase.dir} (${testCase.language}) is recognised by no recipe and carries no patch`, async () => {
      const recipe = recipeById(testCase.recipeId);
      expect(await matchesIn(recipe, safe)).toHaveLength(0);

      const before = readFileSync(join(FIXTURES, safe), 'utf8');
      const report = await autofixFindings([findingAt(safe, testCase.line, testCase.ruleId, testCase.cwe)], { root: FIXTURES });

      expect(report.patches).toHaveLength(0);
      expect(report.summary.patched).toBe(0);
      expect(report.outcomes[0]?.status).toBe('site-not-found');
      expect(readFileSync(join(FIXTURES, safe), 'utf8')).toBe(before);
    });
  }
});

describe('a refusal is recorded with its reason', () => {
  const refusals = [
    { file: 'refusals/deserialization-pickle.py', line: 5, ruleId: 'arniko.deserialization.python', cwe: 'CWE-502', expects: 'no drop-in replacement' },
    { file: 'refusals/deserialization-yaml-loader.py', line: 5, ruleId: 'arniko.deserialization.python', cwe: 'CWE-502', expects: 'already names a Loader' },
    { file: 'refusals/weak-hash-password.py', line: 5, ruleId: 'arniko.weak-crypto.python', cwe: 'CWE-327', expects: 'still a fast digest' },
    { file: 'refusals/weak-hash-cipher.py', line: 5, ruleId: 'arniko.weak-crypto.python', cwe: 'CWE-327', expects: 'algorithm migration' },
    { file: 'refusals/shell-true-string.py', line: 5, ruleId: 'arniko.command-injection.python', cwe: 'CWE-78', expects: 'depends on the shell features' },
    { file: 'refusals/temp-file-attribute.py', line: 6, ruleId: 'bandit.B306', cwe: 'CWE-377', expects: 'not a plain name' },
    { file: 'refusals/credential-fstring.py', line: 5, ruleId: 'arniko.hardcoded-credentials.python', cwe: 'CWE-798', expects: 'assembled from literals' },
    { file: 'refusals/weak-hash-foreign-receiver.py', line: 2, ruleId: 'arniko.weak-crypto.python', cwe: 'CWE-327', expects: 'not the hashlib module' },
    { file: 'refusals/weak-hash-new-password.py', line: 5, ruleId: 'arniko.weak-crypto.python', cwe: 'CWE-327', expects: 'still a fast digest' },
    { file: 'refusals/unserialize-two-arguments.js', line: 4, ruleId: 'arniko.deserialization.javascript', cwe: 'CWE-502', expects: 'more than one argument' },
  ];

  for (const refusal of refusals) {
    it(`${refusal.file} declines`, async () => {
      const report = await autofixFindings([findingAt(refusal.file, refusal.line, refusal.ruleId, refusal.cwe)], { root: FIXTURES });
      expect(report.summary.declined).toBe(1);
      expect(report.patches).toHaveLength(0);
      expect(report.outcomes[0]?.reason).toContain(refusal.expects);
      // A refusal about code that was read is not a gap in the analysis.
      expect(report.complete).toBe(true);
    });
  }
});

describe('a file it cannot parse is never patched', () => {
  it('reports the parse error, produces no patch and says so in the summary', async () => {
    const report = await autofixFindings(
      [findingAt('refusals/broken.py', 2, 'arniko.weak-crypto.python', 'CWE-327')],
      { root: FIXTURES },
    );
    expect(report.summary.unparsed).toBe(1);
    expect(report.summary.patched).toBe(0);
    expect(report.patches).toHaveLength(0);
    expect(report.complete).toBe(false);
    expect(report.gaps[0]).toContain('syntax error');
    expect(report.outcomes[0]?.reason).toMatch(/line \d+/);
  });

  it('does not treat a wrong-shaped file as a clean one', async () => {
    // The same finding against a file that parses gives `site-not-found`, which
    // is a different sentence and a different status. If these two collapsed
    // into one answer, a broken file would read as a fixed one.
    const parsed = await autofixFindings([findingAt('weaken-hash/safe.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], { root: FIXTURES });
    const unparsed = await autofixFindings([findingAt('refusals/broken.py', 2, 'arniko.weak-crypto.python', 'CWE-327')], { root: FIXTURES });
    expect(parsed.outcomes[0]?.status).toBe('site-not-found');
    expect(unparsed.outcomes[0]?.status).toBe('unparsed');
    expect(parsed.complete).toBe(true);
    expect(unparsed.complete).toBe(false);
  });
});

describe('a patch that would not parse is discarded', () => {
  it('drops an edit whose result does not parse, and says the file was not fixed', async () => {
    // A recipe that leaves the call unbalanced is exactly the failure Semgrep
    // fixed by generating fixes from a tree. The engine must catch it, not ship it.
    const brokenRecipe: AutofixRecipe = {
      id: 'test.broken',
      title: 'deliberately invalid',
      class: 'weak-hash',
      target: { ruleIdPrefixes: ['arniko.weak-crypto'] },
      languages: ['py'],
      rationale: 'test fixture',
      visit: (ctx) => {
        const parsed = ctx.root;
        const results: RecipeMatch[] = [];
        const find = (node: typeof parsed): void => {
          if (node.type === 'call' && node.childForFieldName('function')?.text === 'hashlib.md5') {
            results.push({
              startRow: node.startPosition.row,
              endRow: node.endPosition.row,
              edits: [{ start: 0, end: 0, text: 'def broken(:\n' }],
            });
          }
          for (const child of node.namedChildren) find(child);
        };
        find(parsed);
        return results;
      },
    };

    const report = await autofixFindings(
      [findingAt('weaken-hash/vulnerable.py', 5, 'arniko.weak-crypto.python', 'CWE-327')],
      { root: FIXTURES, recipes: [brokenRecipe] },
    );

    expect(report.patches).toHaveLength(0);
    expect(report.outcomes[0]?.status).toBe('rejected');
    expect(report.outcomes[0]?.reason).toContain('did not parse');
    expect(report.summary.rejected).toBe(1);
    expect(report.complete).toBe(false);
  });
});

describe('what the engine could not read', () => {
  it('names a class no recipe covers instead of staying silent', async () => {
    const report = await autofixFindings([findingAt('weaken-hash/vulnerable.py', 5, 'arniko.sql-injection.python', 'CWE-89')], { root: FIXTURES });
    expect(report.outcomes[0]?.status).toBe('no-recipe');
    expect(report.outcomes[0]?.reason).toContain('arniko.sql-injection.python');
    // No recipe examined the site, so the run is not complete. If this were true,
    // a scan of mostly unfixable classes would read as a finished analysis.
    expect(report.complete).toBe(false);
    expect(report.gaps[0]).toContain('no-recipe');
  });

  it('reports a language with no parser as unsupported, not as clean', async () => {
    const report = await autofixFindings([findingAt('refusals/unsupported.rb', 2, 'arniko.hardcoded-credentials.ruby', 'CWE-798')], { root: FIXTURES });
    expect(report.outcomes[0]?.status).toBe('unsupported-language');
    expect(report.complete).toBe(false);
    expect(report.gaps[0]).toContain('no parser');
  });

  it('reports a finding with no location as unread', async () => {
    const report = await autofixFindings([findingAt('weaken-hash/vulnerable.py', 5, 'arniko.weak-crypto.python', 'CWE-327')].map((finding) => ({ ...finding, location: undefined })), { root: FIXTURES });
    expect(report.outcomes[0]?.status).toBe('not-located');
    expect(report.complete).toBe(false);
  });

  it('reports a missing file as unread rather than as nothing to do', async () => {
    const report = await autofixFindings([findingAt('does-not-exist/absent.py', 3, 'arniko.weak-crypto.python', 'CWE-327')], { root: FIXTURES });
    expect(report.outcomes[0]?.status).toBe('file-unreadable');
    expect(report.complete).toBe(false);
  });
});

describe('the patch itself', () => {
  it('applies with git apply, so the diff is a diff and not a description of one', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-apply-'));
    try {
      cpSync(join(FIXTURES, 'hardcoded-credential'), join(dir, 'hardcoded-credential'), { recursive: true });
      execFileSync('git', ['init', '-q'], { cwd: dir });
      const report = await autofixFindings(
        [findingAt('hardcoded-credential/vulnerable.py', 5, 'arniko.hardcoded-credentials.python', 'CWE-798')],
        { root: dir },
      );
      const patch = report.patches[0];
      if (!patch) throw new Error('no patch produced');
      writeFileSync(join(dir, 'fix.patch'), patch.diff);
      execFileSync('git', ['apply', '--check', 'fix.patch'], { cwd: dir });
      execFileSync('git', ['apply', 'fix.patch'], { cwd: dir });
      expect(readFileSync(join(dir, 'hardcoded-credential/vulnerable.py'), 'utf8')).toContain('os.environ["ARNIKO_DB_PASSWORD"]');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('is idempotent: the patched file produces no second patch', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-idem-'));
    try {
      cpSync(join(FIXTURES, 'weaken-hash'), join(dir, 'weaken-hash'), { recursive: true });
      const first = await autofixFindings(
        [findingAt('weaken-hash/vulnerable.py', 5, 'arniko.weak-crypto.python', 'CWE-327')],
        { root: dir, write: true },
      );
      expect(first.patches[0]?.written).toBe(true);
      const second = await autofixFindings(
        [findingAt('weaken-hash/vulnerable.py', 5, 'arniko.weak-crypto.python', 'CWE-327')],
        { root: dir, write: true },
      );
      expect(second.patches).toHaveLength(0);
      expect(second.outcomes[0]?.status).toBe('site-not-found');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('writes nothing unless asked', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-dry-'));
    try {
      cpSync(join(FIXTURES, 'weaken-hash'), join(dir, 'weaken-hash'), { recursive: true });
      const before = readFileSync(join(dir, 'weaken-hash/vulnerable.py'), 'utf8');
      await autofixFindings([findingAt('weaken-hash/vulnerable.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], { root: dir });
      expect(readFileSync(join(dir, 'weaken-hash/vulnerable.py'), 'utf8')).toBe(before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('carries the variable the operator has to set', async () => {
    const report = await autofixFindings(
      [findingAt('hardcoded-credential/vulnerable.py', 5, 'arniko.hardcoded-credentials.python', 'CWE-798')],
      { root: FIXTURES },
    );
    expect(report.patches[0]?.appliedBy[0]?.requiresEnvironmentVariable).toBe('ARNIKO_DB_PASSWORD');
  });

  it('makes one patch from two findings in one file, and applies both', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-two-'));
    try {
      cpSync(join(FIXTURES, 'weaken-hash'), join(dir, 'weaken-hash'), { recursive: true });
      writeFileSync(
        join(dir, 'weaken-hash/two.py'),
        'import hashlib\n\n\ndef a(one, two):\n    first = hashlib.md5(one).hexdigest()\n    second = hashlib.sha1(two).hexdigest()\n    return first, second\n',
      );
      const report = await autofixFindings(
        [
          findingAt('weaken-hash/two.py', 5, 'arniko.weak-crypto.python', 'CWE-327', 'f1'),
          findingAt('weaken-hash/two.py', 6, 'arniko.weak-crypto.python', 'CWE-327', 'f2'),
        ],
        { root: dir, write: true },
      );
      expect(report.patches).toHaveLength(1);
      expect(report.patches[0]?.appliedBy).toHaveLength(2);
      expect(report.summary.patched).toBe(2);
      const written = readFileSync(join(dir, 'weaken-hash/two.py'), 'utf8');
      expect(written).toContain('hashlib.sha256(one)');
      expect(written).toContain('hashlib.sha256(two)');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('refuses two edits that would collide instead of applying one silently', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-collide-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      writeFileSync(join(dir, 'x/two.py'), 'import hashlib\n\n\ndef f(raw):\n    return hashlib.md5(raw).hexdigest()\n');
      const editOn = (id: string, prefix: string, text: string): AutofixRecipe => ({
        id,
        title: id,
        class: 'weak-hash',
        target: { ruleIdPrefixes: [prefix] },
        languages: ['py'],
        rationale: 'test fixture',
        visit: (ctx) => {
          const found: RecipeMatch[] = [];
          const walk = (node: RecipeContext['root']): void => {
            if (node.type === 'call' && node.text.startsWith('hashlib.md5')) {
              const start = ctx.lineStarts[node.startPosition.row]! + node.startPosition.column;
              const end = ctx.lineStarts[node.endPosition.row]! + node.endPosition.column;
              found.push({ startRow: node.startPosition.row, endRow: node.endPosition.row, edits: [{ start, end, text }] });
            }
            for (const child of node.namedChildren) walk(child);
          };
          walk(ctx.root);
          return found;
        },
      });

      const report = await autofixFindings(
        [
          findingAt('x/two.py', 5, 'test.a.weak', 'CWE-327', 'f1'),
          findingAt('x/two.py', 5, 'test.b.weak', 'CWE-327', 'f2'),
        ],
        { root: dir, recipes: [editOn('test.a', 'test.a', 'hashlib.sha256(raw)'), editOn('test.b', 'test.b', 'hashlib.sha512(raw)')] },
      );
      expect(report.patches).toHaveLength(1);
      expect(report.summary.patched).toBe(1);
      expect(report.summary.rejected).toBe(1);
      expect(report.complete).toBe(false);
      expect(report.patches[0]?.diff).toContain('sha256');
      expect(report.patches[0]?.diff).not.toContain('sha512');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('applies one edit when two findings ask for the same one', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-same-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      writeFileSync(join(dir, 'x/two.py'), 'def f():\n    api_key = "sk_live_aaaaaaaa"\n    client_secret = "cs_live_bbbbbbbb"\n    return api_key, client_secret\n');
      const report = await autofixFindings(
        [
          findingAt('x/two.py', 2, 'arniko.hardcoded-credentials.python', 'CWE-798', 'f1'),
          findingAt('x/two.py', 3, 'arniko.hardcoded-credentials.python', 'CWE-798', 'f2'),
        ],
        { root: dir, write: true },
      );
      expect(report.summary.patched).toBe(2);
      expect(report.summary.rejected).toBe(0);
      const written = readFileSync(join(dir, 'x/two.py'), 'utf8');
      expect(written.match(/^import os$/gm) ?? []).toHaveLength(1);
      expect(written).toContain('os.environ["ARNIKO_API_KEY"]');
      expect(written).toContain('os.environ["ARNIKO_CLIENT_SECRET"]');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('finding shapes the contract produces', () => {
  it('reads the rule id from metadata when the adapter only wrote it there', async () => {
    const finding = findingAt('weaken-hash/vulnerable.py', 5, 'x', 'CWE-327');
    const report = await autofixFindings([{ ...finding, ruleId: undefined, metadata: { ruleId: 'arniko.weak-crypto.python' } }], { root: FIXTURES });
    expect(report.outcomes[0]?.status).toBe('patched');
    expect(report.patches[0]?.appliedBy[0]?.ruleId).toBe('arniko.weak-crypto.python');
  });

  it('patches a TypeScript file with the same recipe as JavaScript', async () => {
    const report = await autofixFindings([findingAt('weaken-hash/vulnerable.ts', 4, 'arniko.weak-crypto.hash.javascript', 'CWE-328')], { root: FIXTURES });
    expect(report.outcomes[0]?.status).toBe('patched');
    expect(report.patches[0]?.diff).toContain("createHash('sha256')");
  });
});

describe('the diff format', () => {
  it('marks a file that ends without a newline, so git accepts the patch', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-nonl-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      writeFileSync(join(dir, 'x/a.py'), 'import hashlib\n\n\ndef fingerprint(payload):\n    return hashlib.md5(payload).hexdigest()');
      execFileSync('git', ['init', '-q'], { cwd: dir });
      const report = await autofixFindings([findingAt('x/a.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], { root: dir });
      const patch = report.patches[0];
      if (!patch) throw new Error('no patch produced');
      expect(patch.diff).toContain('\\ No newline at end of file');
      writeFileSync(join(dir, 'fix.patch'), patch.diff);
      execFileSync('git', ['apply', '--check', 'fix.patch'], { cwd: dir });
      execFileSync('git', ['apply', 'fix.patch'], { cwd: dir });
      expect(readFileSync(join(dir, 'x/a.py'), 'utf8')).toBe('import hashlib\n\n\ndef fingerprint(payload):\n    return hashlib.sha256(payload).hexdigest()');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('offsets on files that are not plain ASCII', () => {
  it('edits the right text when a non-ASCII character sits before it on the same line', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-utf8-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      // A column is a UTF-16 index and a byte offset is not, so a character
      // before the edit is exactly what a mixed-unit splice corrupts.
      writeFileSync(join(dir, 'x/utf8.py'), 'import hashlib\n\n\ndef f(payload):\n    tag = "\u00e9\u20b9\ud83d\ude00"; return hashlib.md5(payload).hexdigest()\n');
      const report = await autofixFindings([findingAt('x/utf8.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], { root: dir, write: true });
      expect(report.summary.patched).toBe(1);
      const written = readFileSync(join(dir, 'x/utf8.py'), 'utf8');
      expect(written).toContain('    tag = "\u00e9\u20b9\ud83d\ude00"; return hashlib.sha256(payload).hexdigest()');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('still recognises a site that follows a non-ASCII character', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-utf8-site-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      writeFileSync(join(dir, 'x/utf8.py'), 'import subprocess\n\n\ndef f(msg):\n    msg = "\u00fcber"; return subprocess.run(["ls"], shell=True)\n');
      const report = await autofixFindings([findingAt('x/utf8.py', 5, 'arniko.command-injection.python', 'CWE-78')], { root: dir, write: true });
      expect(report.outcomes[0]?.status).toBe('patched');
      expect(readFileSync(join(dir, 'x/utf8.py'), 'utf8')).toContain('subprocess.run(["ls"])');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('refuses a file that is not valid UTF-8 instead of writing different bytes', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-binary-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      const broken = Buffer.concat([
        Buffer.from('import hashlib\n\n\ndef f(p):\n    return hashlib.md5(p).hexdigest()\n    # '),
        Buffer.from([0xff, 0xfe, 0x80]),
        Buffer.from('\n'),
      ]);
      writeFileSync(join(dir, 'x/latin.py'), broken);
      const report = await autofixFindings([findingAt('x/latin.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], { root: dir, write: true });
      expect(report.patches).toHaveLength(0);
      expect(report.outcomes[0]?.status).toBe('unparsed');
      expect(report.outcomes[0]?.reason).toContain('UTF-8');
      expect(report.complete).toBe(false);
      expect(readFileSync(join(dir, 'x/latin.py')).equals(broken)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('keeps CRLF line endings and still produces a patch git accepts', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-crlf-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      writeFileSync(join(dir, 'x/crlf.py'), 'import hashlib\r\n\r\n\r\ndef f(payload):\r\n    return hashlib.md5(payload).hexdigest()\r\n');
      execFileSync('git', ['init', '-q'], { cwd: dir });
      const report = await autofixFindings([findingAt('x/crlf.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], { root: dir });
      const patch = report.patches[0];
      if (!patch) throw new Error('no patch produced');
      writeFileSync(join(dir, 'fix.patch'), patch.diff);
      execFileSync('git', ['apply', 'fix.patch'], { cwd: dir });
      const written = readFileSync(join(dir, 'x/crlf.py'), 'utf8');
      expect(written).toContain('hashlib.sha256(payload)');
      expect(written).toContain('\r\n');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('a file that ends without a newline, with the change far from the end', () => {
  it('still writes a patch git accepts', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-nonl-far-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      writeFileSync(
        join(dir, 'x/n.py'),
        'import hashlib\n\n\ndef f(p):\n    return hashlib.md5(p).hexdigest()\n\n\ndef g(p):\n    return len(p)',
      );
      execFileSync('git', ['init', '-q'], { cwd: dir });
      const report = await autofixFindings([findingAt('x/n.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], { root: dir });
      const patch = report.patches[0];
      if (!patch) throw new Error('no patch produced');
      // A patch is a text file: its last line ends with a newline whether or not
      // the patched file does.
      expect(patch.diff.endsWith('\n')).toBe(true);
      writeFileSync(join(dir, 'fix.patch'), patch.diff);
      execFileSync('git', ['apply', 'fix.patch'], { cwd: dir });
      expect(readFileSync(join(dir, 'x/n.py'), 'utf8')).toContain('hashlib.sha256(p)');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});


describe('where a finding points', () => {
  it('rewrites the inline require form of node-serialize', async () => {
    const report = await autofixFindings([findingAt('deserialization/inline-require.js', 2, 'arniko.deserialization.javascript', 'CWE-502')], { root: FIXTURES });
    expect(report.outcomes[0]?.status).toBe('patched');
    expect(report.patches[0]?.diff).toContain('JSON.parse(body.session)');
  });

  it('does not patch a site above the line the finding names', async () => {
    // A finding on line 1 with the call on line 5 is a site the recipe did not
    // reach; matching it would patch code the finding never pointed at.
    const report = await autofixFindings([findingAt('weaken-hash/vulnerable.py', 1, 'arniko.weak-crypto.python', 'CWE-327')], { root: FIXTURES });
    expect(report.outcomes[0]?.status).toBe('site-not-found');
    expect(report.patches).toHaveLength(0);
  });
});

describe('guards the review found untested', () => {
  it('refuses to write outside the root', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-outside-'));
    try {
      mkdirSync(join(dir, 'inside'), { recursive: true });
      mkdirSync(join(dir, 'outside'), { recursive: true });
      writeFileSync(join(dir, 'outside/x.py'), 'import hashlib\n\n\ndef f(p):\n    return hashlib.md5(p).hexdigest()\n');
      const before = readFileSync(join(dir, 'outside/x.py'), 'utf8');
      const report = await autofixFindings([findingAt('../outside/x.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], {
        root: join(dir, 'inside'),
        write: true,
      });
      expect(report.patches).toHaveLength(0);
      expect(report.outcomes[0]?.status).toBe('rejected');
      expect(report.outcomes[0]?.reason).toContain('outside the root');
      expect(readFileSync(join(dir, 'outside/x.py'), 'utf8')).toBe(before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('refuses two literals that would land on one environment variable', async () => {
    const report = await autofixFindings([findingAt('refusals/credential-collision.py', 6, 'arniko.hardcoded-credentials.python', 'CWE-798')], { root: FIXTURES });
    expect(report.summary.declined).toBe(1);
    expect(report.patches).toHaveLength(0);
    expect(report.outcomes[0]?.reason).toContain('one environment read');
  });

  it('declines unserialize on a receiver the file does not bind to node-serialize', async () => {
    const report = await autofixFindings([findingAt('refusals/unserialize-foreign.js', 5, 'arniko.deserialization.javascript', 'CWE-502')], { root: FIXTURES });
    expect(report.summary.declined).toBe(1);
    expect(report.outcomes[0]?.reason).toContain('does not bind');
  });

  it('fixes unserialize when the file binds the name to node-serialize', async () => {
    const report = await autofixFindings([findingAt('deserialization/vulnerable.js', 4, 'arniko.deserialization.javascript', 'CWE-502')], { root: FIXTURES });
    expect(report.outcomes[0]?.status).toBe('patched');
    expect(report.patches[0]?.diff).toContain('JSON.parse(body.session)');
  });

  it('declines mktemp in a one-line block, where the close would leave the guard', async () => {
    const report = await autofixFindings([findingAt('refusals/temp-file-inline.py', 5, 'bandit.B306', 'CWE-377')], { root: FIXTURES });
    expect(report.summary.declined).toBe(1);
    expect(report.outcomes[0]?.reason).toContain('shares its line');
  });

  it('makes one patch when two findings spell the same path two ways', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-alias-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      writeFileSync(join(dir, 'x/t.py'), 'import hashlib\n\n\ndef f(a, b):\n    first = hashlib.md5(a).hexdigest()\n    second = hashlib.sha1(b).hexdigest()\n    return first, second\n');
      const report = await autofixFindings(
        [
          findingAt('x/t.py', 5, 'arniko.weak-crypto.python', 'CWE-327', 'f1'),
          findingAt('./x/t.py', 6, 'arniko.weak-crypto.python', 'CWE-327', 'f2'),
        ],
        { root: dir, write: true },
      );
      expect(report.patches).toHaveLength(1);
      expect(report.patches[0]?.appliedBy).toHaveLength(2);
      const written = readFileSync(join(dir, 'x/t.py'), 'utf8');
      expect(written).toContain('hashlib.sha256(a)');
      expect(written).toContain('hashlib.sha256(b)');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('answers rejected rather than throwing when a recipe throws', async () => {
    const exploding: AutofixRecipe = {
      id: 'test.explodes',
      title: 'throws',
      class: 'weak-hash',
      target: { ruleIdPrefixes: ['arniko.weak-crypto'] },
      languages: ['py'],
      rationale: 'test fixture',
      visit: () => {
        throw new Error('recipe exploded');
      },
    };
    const report = await autofixFindings([findingAt('weaken-hash/vulnerable.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], {
      root: FIXTURES,
      recipes: [exploding],
    });
    expect(report.outcomes[0]?.status).toBe('rejected');
    expect(report.outcomes[0]?.reason).toContain('recipe exploded');
    expect(report.complete).toBe(false);
  });

  it('answers rejected rather than throwing when the file cannot be written', async (ctx) => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-ero-'));
    try {
      mkdirSync(join(dir, 'x'), { recursive: true });
      const file = join(dir, 'x/ro.py');
      writeFileSync(file, 'import hashlib\n\n\ndef f(p):\n    return hashlib.md5(p).hexdigest()\n');
      chmodSync(file, 0o444);
      const report = await autofixFindings([findingAt('x/ro.py', 5, 'arniko.weak-crypto.python', 'CWE-327')], { root: dir, write: true });
      if (report.summary.patched === 1) {
        // Root, or a filesystem that ignores mode bits, can write a mode-444
        // file. Asserting the opposite here would make this test pass on the
        // code it exists to catch, so it says it could not run instead.
        ctx.skip();
        return;
      }
      expect(report.outcomes[0]?.status).toBe('rejected');
      expect(report.outcomes[0]?.reason).toContain('could not be written');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

/** The patched text, obtained by applying the engine's diff rather than re-running it. */
function applyPatchToText(relativeFile: string, diff: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-autofix-text-'));
  try {
    cpSync(FIXTURES, dir, { recursive: true });
    execFileSync('git', ['init', '-q'], { cwd: dir });
    writeFileSync(join(dir, 'change.patch'), diff);
    execFileSync('git', ['apply', 'change.patch'], { cwd: dir });
    return readFileSync(join(dir, relativeFile), 'utf8');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
