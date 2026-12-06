/**
 * Dependency reachability: an advisory is `reachable` only with an import
 * and a callsite through it, `present` when imported (or in the lockfile
 * set) without a qualifying call, `unreachable` when never imported — and
 * `unknown`, never unreachable, when an unresolved dynamic import could
 * be hiding the package.
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  classifyDepReachability,
  type DepSourceFile,
} from '../../src/graph/depReachability.js';

function src(path: string, content: string): DepSourceFile {
  return { path, content };
}

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop() as string, { recursive: true, force: true });
});

describe('JavaScript / TypeScript', () => {
  it('is reachable when an affected symbol is imported and called', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0001', affectedSymbols: ['parseBad'] }],
      [
        src(
          'src/a.ts',
          "import { parseBad } from 'badpkg';\nexport const f = (x: string) => parseBad(x);\n",
        ),
      ],
    );
    expect(result?.state).toBe('reachable');
    expect(result?.imports[0]).toMatchObject({ file: 'src/a.ts', line: 1, specifier: 'badpkg' });
    expect(result?.calls[0]).toMatchObject({ file: 'src/a.ts', line: 2, symbol: 'parseBad' });
    expect(result?.evidence.join('\n')).toContain('src/a.ts:2');
  });

  it('is present when imported but the affected symbol is never called', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0002', affectedSymbols: ['parseBad'] }],
      [
        src(
          'src/a.ts',
          "import { parseBad, other } from 'badpkg';\nexport const f = () => other();\n",
        ),
      ],
    );
    expect(result?.state).toBe('present');
    expect(result?.calls).toEqual([]);
  });

  it('is present when imported and never called at all', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0003' }],
      [src('src/a.ts', "import pad from 'badpkg';\nconsole.log(pad);\n")],
    );
    expect(result?.state).toBe('present');
  });

  it('is unreachable when the package is never imported, with dynamic imports named', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0004' }],
      [src('src/a.ts', "import { ok } from 'goodpkg';\nconst m = await import('goodpkg-extra');\nok(m);\n")],
    );
    expect(result?.state).toBe('unreachable');
    expect(result?.reason).toContain('dynamic imports checked');
    expect(result?.reason).toContain('goodpkg-extra');
  });

  it('is present from the lockfile set alone, with no import', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0005' }],
      {
        sourceFiles: [src('src/a.ts', "import { ok } from 'goodpkg';\nok();\n")],
        lockfilePackages: ['badpkg', 'goodpkg'],
      },
    );
    expect(result?.state).toBe('present');
    expect(result?.reason).toContain('lockfile');
  });

  it('matches a scoped package through a subpath import', () => {
    const [result] = classifyDepReachability(
      [{ packageName: '@scope/badpkg', cveId: 'CVE-2026-0006' }],
      [src('src/a.ts', "import { go } from '@scope/badpkg/sub';\ngo();\n")],
    );
    expect(result?.state).toBe('reachable');
  });

  it('accepts the dependencies module finding shape', () => {
    const [result] = classifyDepReachability(
      [{ id: 'CVE-2026-0007', package: { name: 'badpkg' } }],
      [src('src/a.js', "const parse = require('badpkg');\nparse('x');\n")],
    );
    expect(result?.cveId).toBe('CVE-2026-0007');
    expect(result?.state).toBe('reachable');
  });

  it('treats a literal dynamic import as an import', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0008' }],
      [src('src/a.ts', "const m = await import('badpkg');\nm.run();\n")],
    );
    expect(result?.state).toBe('reachable');
    expect(result?.imports[0]?.dynamic).toBe(true);
  });

  it('is unknown, not unreachable, when an unresolved dynamic import could hide it', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0009' }],
      [
        src(
          'src/a.ts',
          "const name = process.argv[2];\nconst m = await import(name);\nm?.run();\n",
        ),
      ],
    );
    expect(result?.state).toBe('unknown');
    expect(result?.unresolvedDynamicImports.length).toBeGreaterThan(0);
    expect(result?.evidence.join('\n')).toContain('unresolved dynamic import');
  });
});

describe('Python', () => {
  it('is reachable for a from-import that is called', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0010', affectedSymbols: ['parse_bad'] }],
      [src('src/a.py', 'from badpkg import parse_bad\n\ndef f(x):\n    return parse_bad(x)\n')],
    );
    expect(result?.state).toBe('reachable');
    expect(result?.calls[0]).toMatchObject({ file: 'src/a.py', symbol: 'parse_bad' });
  });

  it('is present for a plain import that is only read', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0011' }],
      [src('src/a.py', 'import badpkg\n\nprint(badpkg.__version__)\n')],
    );
    expect(result?.state).toBe('present');
  });
});

describe('Rust', () => {
  it('is reachable for a use-imported function that is called', () => {
    const [result] = classifyDepReachability(
      [{ packageName: 'badcrate', cveId: 'CVE-2026-0012', affectedSymbols: ['parse_bad'] }],
      [src('src/main.rs', 'use badcrate::parse_bad;\n\nfn f() { parse_bad(1); }\n')],
    );
    expect(result?.state).toBe('reachable');
    expect(result?.imports[0]?.specifier).toBe('badcrate');
  });
});

describe('Go', () => {
  it('is reachable for a package-qualified call', () => {
    const [result] = classifyDepReachability(
      [
        {
          packageName: 'example.com/badpkg',
          cveId: 'CVE-2026-0013',
          affectedSymbols: ['ParseBad'],
        },
      ],
      [
        src(
          'main.go',
          'package main\n\nimport (\n\t"example.com/badpkg"\n)\n\nfunc f() { badpkg.ParseBad(nil) }\n',
        ),
      ],
    );
    expect(result?.state).toBe('reachable');
    expect(result?.calls[0]?.symbol).toBe('ParseBad');
  });
});

describe('filesystem roots', () => {
  it('walks a real tree and finds the import and call', () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-dep-reach-'));
    dirs.push(root);
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(
      join(root, 'src', 'a.ts'),
      "import { parseBad } from 'badpkg';\nparseBad('x');\n",
      'utf8',
    );
    writeFileSync(join(root, 'src', 'b.py'), 'from other import thing\nthing()\n', 'utf8');

    const [result] = classifyDepReachability(
      [{ packageName: 'badpkg', cveId: 'CVE-2026-0014', affectedSymbols: ['parseBad'] }],
      root,
    );
    expect(result?.state).toBe('reachable');
    expect(result?.filesScanned).toBe(2);
    expect(result?.imports[0]?.file).toBe('src/a.ts');
  });
});
