/**
 * Source files that cannot load, and a scanner-shaped stub that returns nothing.
 *
 * Two files carried a broken import hidden behind `@ts-ignore`: nothing loaded
 * them, so the typechecker never saw them and a future caller would have met a
 * module-not-found at runtime (D-004). `src/performance/batch-scanner.ts`
 * returned an empty findings list for every repository it cloned, which is the
 * false-clean shape the product forbids (D-008).
 *
 * Both classes are mechanical, so they are tests: every relative import under
 * `src/` must resolve to a file in the tree, and no source file may hold a
 * placeholder scanner that returns an empty finding list.
 */

import { describe, expect, it } from 'vitest';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '../..');
const SRC = join(ROOT, 'src');

function sourceFiles(directory: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(directory)) {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) files.push(...sourceFiles(path));
    else if (/\.(ts|mts|cts|tsx)$/.test(path)) files.push(path);
  }
  return files.sort();
}

// A clause may span lines (`import {\n  a,\n} from './x.js'`), so the clause
// matches anything except a semicolon rather than one line.
const STATIC_IMPORT = /^\s*(?:import|export)\b[^;]*?\bfrom\s+['"](\.\.?\/[^'"]+)['"]/gm;
const SIDE_EFFECT_IMPORT = /^\s*import\s+['"](\.\.?\/[^'"]+)['"]/gm;
const DYNAMIC_IMPORT = /(?:^|[^\w])import\(\s*['"](\.\.?\/[^'"]+)['"]/gm;

/** Relative specifiers in one file, in source order. */
function relativeImports(text: string): string[] {
  const found: string[] = [];
  for (const pattern of [STATIC_IMPORT, SIDE_EFFECT_IMPORT, DYNAMIC_IMPORT]) {
    for (const match of text.matchAll(pattern)) {
      if (match[1]) found.push(match[1]);
    }
  }
  return found;
}

describe('every relative import under src/ resolves to a source file', () => {
  const files = sourceFiles(SRC);

  it('finds the source tree', () => {
    expect(files.length).toBeGreaterThan(100);
  });

  it('reads a multi-line import clause and a dynamic import with options', () => {
    const sample = `import {\n  alpha,\n  beta,\n} from './missing-module.js';\nconst later = import('./other.js', { with: { type: 'json' } });\n`;
    expect(relativeImports(sample)).toEqual(['./missing-module.js', './other.js']);
  });

  it('resolves every static, side-effect and dynamic relative import', () => {
    const broken: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, 'utf8');
      for (const specifier of relativeImports(text)) {
        const base = resolve(dirname(file), specifier);
        const candidates = specifier.endsWith('.js')
          ? [`${base.slice(0, -3)}.ts`]
          : [base, `${base}.ts`, join(base, 'index.ts')];
        if (!candidates.some((candidate) => existsSync(candidate))) {
          broken.push(`${file.slice(ROOT.length + 1)} imports ${specifier}`);
        }
      }
    }
    expect(broken).toEqual([]);
  });
});

describe('no placeholder scanner returns an empty finding list', () => {
  it('holds no run-scanners-here stub under src/', () => {
    const placeholders: string[] = [];
    for (const file of sourceFiles(SRC)) {
      const text = readFileSync(file, 'utf8');
      if (/\/\/\s*run scanners here/i.test(text)) {
        placeholders.push(file.slice(ROOT.length + 1));
      }
    }
    expect(placeholders).toEqual([]);
  });

  it('does not ship the removed batch stub', () => {
    expect(existsSync(join(SRC, 'performance', 'batch-scanner.ts'))).toBe(false);
  });
});
