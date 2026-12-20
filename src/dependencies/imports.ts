/**
 * Bounded import scan for dependency reachability.
 *
 * Walks the project source tree once, sorted, and indexes which files import
 * which package roots. The index is built in one pass so annotating N findings
 * never turns into N walks of the tree. Anything that stops the walk early —
 * a bound hit, an unreadable file — marks the scan incomplete so it can never
 * support an `unreachable` verdict.
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative, sep } from 'node:path';
import { normaliseName, type Ecosystem } from './ecosystems.js';

const MAX_SOURCE_FILES = 20_000;
const MAX_DEPTH = 40;
const MAX_SOURCE_BYTES = 512 * 1024;

// Build outputs and installed dependencies are not the project's own source:
// scanning them would be unbounded and would count a dependency's internal
// imports as the application importing it.
const SKIP_DIRECTORIES = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  '.venv',
  'venv',
  '__pycache__',
  'dist',
  'build',
  'target',
  'coverage',
  '.next',
  '.cache',
]);

const JS_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.vue', '.svelte']);

export interface ImportIndex {
  npm: Map<string, Set<string>>;
  pypi: Map<string, Set<string>>;
  go: Map<string, Set<string>>;
  crates: Map<string, Set<string>>;
}

export interface ImportScan {
  index: ImportIndex;
  complete: boolean;
  failure: string | null;
  filesScanned: number;
}

function emptyIndex(): ImportIndex {
  return { npm: new Map(), pypi: new Map(), go: new Map(), crates: new Map() };
}

function addImport(map: Map<string, Set<string>>, key: string, file: string): void {
  if (key.length === 0) return;
  let set = map.get(key);
  if (!set) {
    set = new Set();
    map.set(key, set);
  }
  set.add(file);
}

/** Remove comments while preserving string literals, so commented imports do not count. */
function stripCStyleComments(source: string): string {
  let out = '';
  let index = 0;
  let quote: string | null = null;
  while (index < source.length) {
    const char = source[index] as string;
    if (quote !== null) {
      out += char;
      if (char === '\\' && index + 1 < source.length) {
        out += source[index + 1] as string;
        index += 2;
        continue;
      }
      if (char === quote) quote = null;
      index += 1;
      continue;
    }
    if (char === '"' || char === "'" || char === '`') {
      quote = char;
      out += char;
      index += 1;
      continue;
    }
    const next = source[index + 1];
    if (char === '/' && next === '/') {
      while (index < source.length && source[index] !== '\n') {
        out += ' ';
        index += 1;
      }
      continue;
    }
    if (char === '/' && next === '*') {
      out += '  ';
      index += 2;
      while (index < source.length && !(source[index] === '*' && source[index + 1] === '/')) {
        out += source[index] === '\n' ? '\n' : ' ';
        index += 1;
      }
      if (index < source.length) {
        out += '  ';
        index += 2;
      }
      continue;
    }
    out += char;
    index += 1;
  }
  return out;
}

/** Remove Python `#` comments outside string literals (including triple quotes). */
function stripPythonComments(source: string): string {
  let out = '';
  let index = 0;
  let quote: string | null = null;
  while (index < source.length) {
    const char = source[index] as string;
    if (quote !== null) {
      if (char === '\\' && index + 1 < source.length) {
        out += char + (source[index + 1] as string);
        index += 2;
        continue;
      }
      if (source.startsWith(quote, index)) {
        out += quote;
        index += quote.length;
        quote = null;
        continue;
      }
      out += char;
      index += 1;
      continue;
    }
    if (source.startsWith('"""', index) || source.startsWith("'''", index)) {
      quote = source.slice(index, index + 3);
      out += quote;
      index += 3;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      out += char;
      index += 1;
      continue;
    }
    if (char === '#') {
      while (index < source.length && source[index] !== '\n') {
        out += ' ';
        index += 1;
      }
      continue;
    }
    out += char;
    index += 1;
  }
  return out;
}

function extractJsImports(source: string): string[] {
  const code = stripCStyleComments(source);
  const specifiers: string[] = [];
  const fromPattern = /\b(?:import|export)\s+(?:type\s+)?(?:[^'"\n]*?\s+from\s+)?['"]([^'"\n]+)['"]/g;
  const callPattern = /\b(?:require|import)\s*\(\s*['"]([^'"\n]+)['"]\s*\)/g;
  for (const pattern of [fromPattern, callPattern]) {
    for (const match of code.matchAll(pattern)) {
      if (match[1]) specifiers.push(match[1]);
    }
  }
  return specifiers;
}

function npmRoot(specifier: string): string | null {
  const trimmed = specifier.trim();
  if (trimmed.length === 0 || trimmed.startsWith('.') || trimmed.startsWith('/') || trimmed.startsWith('#')) {
    return null;
  }
  const parts = trimmed.split('/');
  if (trimmed.startsWith('@')) {
    if (parts.length < 2 || !parts[1]) return null;
    return `${parts[0]}/${parts[1]}`.toLowerCase();
  }
  return parts[0] ? parts[0].toLowerCase() : null;
}

function extractPythonModules(source: string): string[] {
  const code = stripPythonComments(source);
  const modules: string[] = [];
  for (const rawLine of code.split('\n')) {
    const line = rawLine.trim();
    if (line.startsWith('import ')) {
      for (const part of line.slice('import '.length).split(',')) {
        const name = part.trim().split(/\s+as\s+/)[0]?.trim() ?? '';
        if (/^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/.test(name)) modules.push(name);
      }
      continue;
    }
    if (line.startsWith('from ')) {
      const match = /^from\s+([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s+import\b/.exec(line);
      if (match?.[1]) modules.push(match[1]);
    }
  }
  return modules;
}

function extractGoImports(source: string): string[] {
  const code = stripCStyleComments(source);
  const paths: string[] = [];
  let inBlock = false;
  for (const rawLine of code.split('\n')) {
    const line = rawLine.trim();
    if (!inBlock && /^import\s*\(/.test(line)) {
      inBlock = true;
      continue;
    }
    if (inBlock && line.startsWith(')')) {
      inBlock = false;
      continue;
    }
    const isImportLine = inBlock || /^import\s+(?:[\w.]+\s+)?["`]/.test(line);
    if (!isImportLine) continue;
    for (const match of rawLine.matchAll(/["`]([^"`\n]+)["`]/g)) {
      if (match[1]) paths.push(match[1]);
    }
  }
  return paths;
}

function extractRustCrates(source: string): string[] {
  const code = stripCStyleComments(source);
  const roots: string[] = [];
  for (const match of code.matchAll(/\buse\s+(?:::)?([A-Za-z_][A-Za-z0-9_]*)/g)) {
    const root = match[1];
    if (root && !['crate', 'self', 'super', 'std', 'core', 'alloc'].includes(root)) roots.push(root);
  }
  for (const match of code.matchAll(/\bextern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)/g)) {
    if (match[1]) roots.push(match[1]);
  }
  return roots;
}

function cargoKey(name: string): string {
  return normaliseName('crates.io', name).replace(/-/g, '_');
}

function indexSourceText(index: ImportIndex, file: string, extension: string, text: string): void {
  if (JS_EXTENSIONS.has(extension)) {
    for (const specifier of extractJsImports(text)) {
      const root = npmRoot(specifier);
      if (root) addImport(index.npm, root, file);
    }
    return;
  }
  if (extension === '.py' || extension === '.pyi') {
    for (const module of extractPythonModules(text)) {
      const parts = module.split('.').filter(Boolean);
      for (let length = 1; length <= parts.length; length += 1) {
        addImport(index.pypi, normaliseName('PyPI', parts.slice(0, length).join('.')), file);
      }
    }
    return;
  }
  if (extension === '.go') {
    for (const path of extractGoImports(text)) {
      const segments = path.split('/').filter(Boolean);
      for (let length = 1; length <= segments.length; length += 1) {
        addImport(index.go, segments.slice(0, length).join('/'), file);
      }
    }
    return;
  }
  if (extension === '.rs') {
    for (const root of extractRustCrates(text)) addImport(index.crates, cargoKey(root), file);
  }
}

/** Walk the source tree once, sorted, with hard bounds. */
export function scanImports(root: string): ImportScan {
  const index = emptyIndex();
  const state: ImportScan = { index, complete: true, failure: null, filesScanned: 0 };

  try {
    if (!statSync(root).isDirectory()) {
      state.complete = false;
      state.failure = 'project path is not a directory';
      return state;
    }
  } catch (error) {
    state.complete = false;
    state.failure = `project path could not be read: ${error instanceof Error ? error.message : String(error)}`;
    return state;
  }

  const fail = (detail: string): void => {
    state.complete = false;
    if (state.failure === null) state.failure = detail;
  };

  const walk = (directory: string, depth: number): void => {
    if (state.filesScanned >= MAX_SOURCE_FILES) return;
    if (depth > MAX_DEPTH) {
      fail(`source tree exceeds the depth bound of ${MAX_DEPTH}`);
      return;
    }
    let entries;
    try {
      entries = readdirSync(directory, { withFileTypes: true }).sort((left, right) =>
        left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
      );
    } catch (error) {
      fail(
        `directory ${relative(root, directory) || '.'} could not be read: ${error instanceof Error ? error.message : String(error)}`,
      );
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = join(directory, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRECTORIES.has(entry.name)) walk(full, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      const extension = extname(entry.name).toLowerCase();
      const supported =
        JS_EXTENSIONS.has(extension) || extension === '.py' || extension === '.pyi' || extension === '.go' || extension === '.rs';
      if (!supported) continue;
      if (state.filesScanned >= MAX_SOURCE_FILES) {
        fail(`source tree has more than ${MAX_SOURCE_FILES} source files; the import scan stopped at the bound`);
        return;
      }
      const rel = relative(root, full).split(sep).join('/');
      let size: number;
      try {
        size = statSync(full).size;
      } catch (error) {
        fail(`source file ${rel} could not be read: ${error instanceof Error ? error.message : String(error)}`);
        continue;
      }
      if (size > MAX_SOURCE_BYTES) {
        fail(`source file ${rel} exceeds the ${MAX_SOURCE_BYTES}-byte bound and was not scanned`);
        continue;
      }
      let text: string;
      try {
        text = readFileSync(full, 'utf8');
      } catch (error) {
        fail(`source file ${rel} could not be read: ${error instanceof Error ? error.message : String(error)}`);
        continue;
      }
      state.filesScanned += 1;
      indexSourceText(index, rel, extension, text);
    }
  };

  walk(root, 0);
  return state;
}

/** Sorted importing files for one package, from the prebuilt index. */
export function importingFiles(
  index: ImportIndex,
  pkg: { ecosystem: Ecosystem; name: string },
): string[] {
  let files: Set<string> | undefined;
  switch (pkg.ecosystem) {
    case 'npm': {
      const key = npmRoot(pkg.name);
      files = key ? index.npm.get(key) : undefined;
      break;
    }
    case 'PyPI':
      files = index.pypi.get(normaliseName('PyPI', pkg.name));
      break;
    case 'Go':
      files = index.go.get(pkg.name);
      break;
    case 'crates.io':
      files = index.crates.get(cargoKey(pkg.name));
      break;
  }
  return files ? [...files].sort() : [];
}
