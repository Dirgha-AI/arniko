/**
 * Dependency-advisory reachability at the import/call level.
 *
 * Given lockfile/OSV-style advisories (`packageName`, `cveId`, optional
 * `affectedSymbols`) and the project sources, classify each advisory:
 *
 * - `reachable` — the package is imported **and** a call through that import
 *   was found, with `file:line` evidence for both. When `affectedSymbols`
 *   is given, the call must use one of those symbols; any other call is
 *   not evidence the vulnerable function runs.
 * - `present` — the package is imported (or named in the supplied lockfile
 *   package set) but no qualifying callsite was found.
 * - `unreachable` — the package is never imported in the scanned roots and
 *   is not in the lockfile set. The result names the dynamic imports that
 *   were checked; a literal dynamic import of the package would itself be
 *   an import (`present`/`reachable`), so this state is only claimed when
 *   no unresolved dynamic import could be hiding it.
 * - `unknown` — the package was not found, but a non-literal dynamic import
 *   (`import(x)`, `import(\`pkg/${x}\`)`) exists somewhere in the scanned
 *   roots. Such a site could load anything, so absence is not evidence:
 *   the answer is unknown with the site named, never folded into
 *   `unreachable`.
 *
 * This is an import/call-site analysis over JS/TS, Python, Rust and Go
 * sources. It does not build an entry-point-to-callsite path (that is the
 * code graph's job); `reachable` here means "direct import + callsite",
 * and the evidence fields say exactly that pair of locations.
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';

export type DepReachabilityState = 'reachable' | 'present' | 'unreachable' | 'unknown';

/** The advisory shapes callers actually hold: ours, or an OSV-style record. */
export interface DepAdvisoryInput {
  packageName?: string;
  package?: { name: string };
  cveId?: string;
  id?: string;
  affectedSymbols?: string[];
  ecosystem?: string;
  version?: string;
}

export interface DepSourceFile {
  path: string;
  content: string;
}

export interface DepReachabilityOptions {
  /** Directory (or file) roots to scan. Defaults to the current directory. */
  roots?: string[];
  /** Single-root shorthand. */
  root?: string;
  /** Package names known to be in the lockfile(s), as recorded there. */
  lockfilePackages?: string[];
  /** In-memory sources instead of walking the filesystem. */
  sourceFiles?: DepSourceFile[];
}

export interface DepImportEvidence {
  file: string;
  line: number;
  specifier: string;
  dynamic: boolean;
  boundNames: string[];
  importedNames: string[];
}

export interface DepCallEvidence {
  file: string;
  line: number;
  symbol: string;
  callText: string;
}

export interface DepDynamicImportEvidence {
  file: string;
  line: number;
  /** The literal specifier, or null when the specifier is computed. */
  specifier: string | null;
  unresolved: boolean;
}

export interface DepReachabilityResult {
  packageName: string;
  cveId: string;
  advisoryId: string;
  state: DepReachabilityState;
  /** Alias of `state`. */
  classification: DepReachabilityState;
  affectedSymbols: string[];
  reason: string;
  imports: DepImportEvidence[];
  calls: DepCallEvidence[];
  dynamicImports: DepDynamicImportEvidence[];
  unresolvedDynamicImports: DepDynamicImportEvidence[];
  filesScanned: number;
  /** One-sentence evidence trail with `file:line` locations. */
  evidence: string[];
}

type Lang = 'js' | 'py' | 'rs' | 'go';

interface Binding {
  local: string;
  imported: string | null;
  namespace: boolean;
  star: boolean;
  specifier: string;
  file: string;
  line: number;
  dynamic: boolean;
  lang: Lang;
}

interface ImportRecord {
  specifier: string;
  file: string;
  line: number;
  dynamic: boolean;
  boundNames: string[];
  importedNames: string[];
  lang: Lang;
}

interface FileAnalysis {
  file: string;
  lang: Lang;
  text: string;
  bindings: Binding[];
  imports: ImportRecord[];
  dynamicImports: DepDynamicImportEvidence[];
}

const EXTENSIONS: Record<string, Lang> = {
  '.js': 'js',
  '.mjs': 'js',
  '.cjs': 'js',
  '.ts': 'js',
  '.mts': 'js',
  '.cts': 'js',
  '.tsx': 'js',
  '.jsx': 'js',
  '.py': 'py',
  '.rs': 'rs',
  '.go': 'go',
};

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'target',
  '.venv',
  'venv',
  '__pycache__',
  '.arniko',
  '.next',
  'coverage',
  '.tox',
]);

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text[i] === '\n') line += 1;
  }
  return line;
}

function jsPackageOf(specifier: string): string | null {
  if (
    specifier.startsWith('.') ||
    specifier.startsWith('/') ||
    specifier.startsWith('\\')
  ) {
    return null;
  }
  const parts = specifier.split('/').filter(Boolean);
  if (specifier.startsWith('@')) {
    const [scope, name] = parts;
    return scope !== undefined && name !== undefined ? `${scope}/${name}` : null;
  }
  return parts[0] ?? null;
}

function lastSegment(name: string): string {
  const parts = name.split('/').filter(Boolean);
  return parts[parts.length - 1] ?? name;
}

function pyTop(name: string): string {
  return (name.split('.')[0] ?? name).toLowerCase().replace(/-/g, '_');
}

function bindingMatchesPackage(binding: Binding, packageName: string): boolean {
  const pkg = packageName.trim();
  switch (binding.lang) {
    case 'js':
      return jsPackageOf(binding.specifier) === pkg;
    case 'py':
      return pyTop(binding.specifier) === pyTop(lastSegment(pkg));
    case 'rs':
      return (
        pyTop(binding.specifier.split('::')[0] ?? binding.specifier) ===
        pyTop(lastSegment(pkg))
      );
    case 'go':
      return (
        binding.specifier === pkg ||
        binding.specifier.startsWith(`${pkg}/`) ||
        lastSegment(binding.specifier) === lastSegment(pkg)
      );
  }
}

function importMatchesPackage(record: ImportRecord, packageName: string): boolean {
  return bindingMatchesPackage(
    {
      local: '',
      imported: null,
      namespace: false,
      star: false,
      specifier: record.specifier,
      file: record.file,
      line: record.line,
      dynamic: record.dynamic,
      lang: record.lang,
    },
    packageName,
  );
}

/* ------------------------------------------------------------------ */
/* JS / TS                                                             */
/* ------------------------------------------------------------------ */

function addImportRecord(
  analysis: FileAnalysis,
  specifier: string,
  line: number,
  dynamic: boolean,
): ImportRecord {
  const existing = analysis.imports.find(
    (record) =>
      record.specifier === specifier &&
      record.line === line &&
      record.dynamic === dynamic,
  );
  if (existing) return existing;
  const record: ImportRecord = {
    specifier,
    file: analysis.file,
    line,
    dynamic,
    boundNames: [],
    importedNames: [],
    lang: analysis.lang,
  };
  analysis.imports.push(record);
  return record;
}

function parseJsBindingClause(
  clause: string,
): Array<{ local: string; imported: string | null; namespace: boolean }> {
  const out: Array<{ local: string; imported: string | null; namespace: boolean }> = [];
  const trimmed = clause.trim();
  const namespaceMatch = /\*\s+as\s+([A-Za-z_$][\w$]*)/.exec(trimmed);
  const namedMatch = /\{([^}]*)\}/.exec(trimmed);
  const head = trimmed
    .replace(/\{[^}]*\}/, '')
    .replace(/\*\s+as\s+[A-Za-z_$][\w$]*/, '')
    .trim()
    .replace(/,$/, '')
    .trim();

  if (head !== '' && /^[A-Za-z_$][\w$]*$/.test(head)) {
    out.push({ local: head, imported: 'default', namespace: false });
  }
  if (namespaceMatch?.[1]) {
    out.push({ local: namespaceMatch[1], imported: '*', namespace: true });
  }
  const named = namedMatch?.[1];
  if (named !== undefined) {
    for (const part of named.split(',')) {
      const item = part.trim().replace(/^type\s+/, '');
      if (item === '') continue;
      const asMatch = /^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/.exec(item);
      const imported = asMatch?.[1];
      if (imported === undefined) continue;
      out.push({
        local: asMatch?.[2] ?? imported,
        imported,
        namespace: false,
      });
    }
  }
  return out;
}

function parseDestrucutreNames(text: string): string[] {
  return text
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const m = /^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?/.exec(part);
      return m ? { imported: m[1] ?? '', local: m[2] ?? m[1] ?? '' } : null;
    })
    .filter((value): value is { imported: string; local: string } => value !== null)
    .map((value) => `${value.imported}=${value.local}`);
}

function parseJavaScript(analysis: FileAnalysis): void {
  const { text } = analysis;
  let match: RegExpExecArray | null;

  const importFromRe = /\bimport\s+(type\s+)?([^'";]*?)\s+from\s+['"]([^'"]+)['"]/g;
  while ((match = importFromRe.exec(text)) !== null) {
    const specifier = match[3] ?? '';
    const line = lineAt(text, match.index);
    const record = addImportRecord(analysis, specifier, line, false);
    for (const binding of parseJsBindingClause(match[2] ?? '')) {
      analysis.bindings.push({
        ...binding,
        star: false,
        specifier,
        file: analysis.file,
        line,
        dynamic: false,
        lang: 'js',
      });
      record.boundNames.push(binding.local);
      if (binding.imported) record.importedNames.push(binding.imported);
    }
  }

  const sideEffectRe = /\bimport\s+['"]([^'"]+)['"]/g;
  while ((match = sideEffectRe.exec(text)) !== null) {
    addImportRecord(analysis, match[1] ?? '', lineAt(text, match.index), false);
  }

  const exportFromRe = /\bexport\s+(type\s+)?[^'";]*?\s+from\s+['"]([^'"]+)['"]/g;
  while ((match = exportFromRe.exec(text)) !== null) {
    addImportRecord(analysis, match[2] ?? '', lineAt(text, match.index), false);
  }

  const requireAssignRe =
    /(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((match = requireAssignRe.exec(text)) !== null) {
    const target = match[1] ?? '';
    const specifier = match[2] ?? '';
    const line = lineAt(text, match.index);
    const record = addImportRecord(analysis, specifier, line, false);
    if (target.startsWith('{')) {
      for (const pair of parseDestrucutreNames(target.slice(1, -1))) {
        const [imported = '', local = imported] = pair.split('=');
        analysis.bindings.push({
          local,
          imported,
          namespace: false,
          star: false,
          specifier,
          file: analysis.file,
          line,
          dynamic: false,
          lang: 'js',
        });
        record.boundNames.push(local);
        record.importedNames.push(imported);
      }
    } else if (/^[A-Za-z_$][\w$]*$/.test(target)) {
      analysis.bindings.push({
        local: target,
        imported: 'default',
        namespace: false,
        star: false,
        specifier,
        file: analysis.file,
        line,
        dynamic: false,
        lang: 'js',
      });
      record.boundNames.push(target);
      record.importedNames.push('default');
    }
  }

  const bareRequireRe = /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((match = bareRequireRe.exec(text)) !== null) {
    addImportRecord(analysis, match[1] ?? '', lineAt(text, match.index), false);
  }

  const dynamicLiteralRe =
    /(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*await\s+import\s*\(\s*['"]([^'"]+)['"]\s*\)|\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)|\bimport\s*\(\s*`([^`$]+)`\s*\)/g;
  while ((match = dynamicLiteralRe.exec(text)) !== null) {
    const specifier = match[2] ?? match[3] ?? match[4] ?? '';
    const line = lineAt(text, match.index);
    addImportRecord(analysis, specifier, line, true);
    analysis.dynamicImports.push({
      file: analysis.file,
      line,
      specifier,
      unresolved: false,
    });
    const target = match[1];
    if (target !== undefined && target.startsWith('{')) {
      const record = addImportRecord(analysis, specifier, line, true);
      for (const pair of parseDestrucutreNames(target.slice(1, -1))) {
        const [imported = '', local = imported] = pair.split('=');
        analysis.bindings.push({
          local,
          imported,
          namespace: false,
          star: false,
          specifier,
          file: analysis.file,
          line,
          dynamic: true,
          lang: 'js',
        });
        if (!record.boundNames.includes(local)) record.boundNames.push(local);
        if (!record.importedNames.includes(imported)) record.importedNames.push(imported);
      }
    } else if (target !== undefined && /^[A-Za-z_$][\w$]*$/.test(target)) {
      const record = addImportRecord(analysis, specifier, line, true);
      analysis.bindings.push({
        local: target,
        imported: '*',
        namespace: true,
        star: false,
        specifier,
        file: analysis.file,
        line,
        dynamic: true,
        lang: 'js',
      });
      if (!record.boundNames.includes(target)) record.boundNames.push(target);
    }
  }

  const dynamicOpenRe = /\bimport\s*\(\s*(?![`'"])([^)]*)\)/g;
  while ((match = dynamicOpenRe.exec(text)) !== null) {
    analysis.dynamicImports.push({
      file: analysis.file,
      line: lineAt(text, match.index),
      specifier: null,
      unresolved: true,
    });
  }
  const dynamicTemplateRe = /\bimport\s*\(\s*`([^`]*)`/g;
  while ((match = dynamicTemplateRe.exec(text)) !== null) {
    if ((match[1] ?? '').includes('$')) {
      analysis.dynamicImports.push({
        file: analysis.file,
        line: lineAt(text, match.index),
        specifier: null,
        unresolved: true,
      });
    }
  }
}

/* ------------------------------------------------------------------ */
/* Python                                                              */
/* ------------------------------------------------------------------ */

function parsePython(analysis: FileAnalysis): void {
  const { text } = analysis;
  let match: RegExpExecArray | null;

  const fromRe =
    /^[ \t]*from\s+([\w.]+)\s+import\s+(?:\(([^)]*)\)|([^\n;]+))/gm;
  while ((match = fromRe.exec(text)) !== null) {
    const specifier = match[1] ?? '';
    if (specifier.startsWith('.')) continue;
    const line = lineAt(text, match.index);
    const namesText = (match[2] ?? match[3] ?? '').replace(/\s+/g, ' ');
    const record = addImportRecord(analysis, specifier, line, false);
    for (const part of namesText.split(',')) {
      const item = part.trim();
      if (item === '') continue;
      if (item === '*') {
        analysis.bindings.push({
          local: '*',
          imported: '*',
          namespace: true,
          star: true,
          specifier,
          file: analysis.file,
          line,
          dynamic: false,
          lang: 'py',
        });
        record.boundNames.push('*');
        continue;
      }
      const asMatch = /^([\w]+)(?:\s+as\s+([\w]+))?$/.exec(item);
      const imported = asMatch?.[1];
      if (imported === undefined) continue;
      const local = asMatch?.[2] ?? imported;
      analysis.bindings.push({
        local,
        imported,
        namespace: false,
        star: false,
        specifier,
        file: analysis.file,
        line,
        dynamic: false,
        lang: 'py',
      });
      record.boundNames.push(local);
      record.importedNames.push(imported);
    }
  }

  const plainRe = /^[ \t]*import\s+([^\n;]+)$/gm;
  while ((match = plainRe.exec(text)) !== null) {
    const line = lineAt(text, match.index);
    for (const part of (match[1] ?? '').split(',')) {
      const item = part.trim();
      if (item === '') continue;
      const asMatch = /^([\w.]+)(?:\s+as\s+([\w]+))?$/.exec(item);
      const specifier = asMatch?.[1];
      if (specifier === undefined) continue;
      const local = asMatch?.[2] ?? specifier.split('.')[0] ?? specifier;
      const record = addImportRecord(analysis, specifier, line, false);
      analysis.bindings.push({
        local,
        imported: specifier,
        namespace: true,
        star: false,
        specifier,
        file: analysis.file,
        line,
        dynamic: false,
        lang: 'py',
      });
      record.boundNames.push(local);
      record.importedNames.push(specifier);
    }
  }

  // `importlib.import_module("x")` / `__import__("x")` are dynamic imports.
  const dynRe = /\b(?:import_module|__import__)\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((match = dynRe.exec(text)) !== null) {
    const line = lineAt(text, match.index);
    addImportRecord(analysis, match[1] ?? '', line, true);
    analysis.dynamicImports.push({
      file: analysis.file,
      line,
      specifier: match[1] ?? '',
      unresolved: false,
    });
  }
  const dynOpenRe = /\b(?:import_module|__import__)\s*\(\s*(?![`'"])([^)]*)\)/g;
  while ((match = dynOpenRe.exec(text)) !== null) {
    analysis.dynamicImports.push({
      file: analysis.file,
      line: lineAt(text, match.index),
      specifier: null,
      unresolved: true,
    });
  }
}

/* ------------------------------------------------------------------ */
/* Rust                                                                */
/* ------------------------------------------------------------------ */

function parseRust(analysis: FileAnalysis): void {
  const { text } = analysis;
  let match: RegExpExecArray | null;

  const groupRe = /\buse\s+([\w-]+)::\{([^}]*)\}\s*;/g;
  while ((match = groupRe.exec(text)) !== null) {
    const crate = match[1] ?? '';
    const line = lineAt(text, match.index);
    const record = addImportRecord(analysis, crate, line, false);
    for (const part of (match[2] ?? '').split(',')) {
      const item = part.trim();
      if (item === '') continue;
      const asMatch = /^([\w]+)(?:\s+as\s+([\w]+))?$/.exec(item);
      const imported = asMatch?.[1];
      if (imported === undefined) continue;
      const local = asMatch?.[2] ?? imported;
      analysis.bindings.push({
        local,
        imported,
        namespace: false,
        star: false,
        specifier: crate,
        file: analysis.file,
        line,
        dynamic: false,
        lang: 'rs',
      });
      record.boundNames.push(local);
      record.importedNames.push(imported);
    }
  }

  const pathRe = /\buse\s+([\w-]+(?:::[\w-]+)+)\s*;/g;
  while ((match = pathRe.exec(text)) !== null) {
    const fullPath = match[1] ?? '';
    const segments = fullPath.split('::');
    const crate = segments[0] ?? '';
    const imported = segments[segments.length - 1] ?? '';
    const line = lineAt(text, match.index);
    const record = addImportRecord(analysis, crate, line, false);
    analysis.bindings.push({
      local: imported,
      imported,
      namespace: segments.length === 2 ? false : true,
      star: false,
      specifier: crate,
      file: analysis.file,
      line,
      dynamic: false,
      lang: 'rs',
    });
    record.boundNames.push(imported);
    record.importedNames.push(imported);
  }

  const singleRe = /\buse\s+([\w-]+)\s*;/g;
  while ((match = singleRe.exec(text)) !== null) {
    // Skip the crate segment of a group/path use already handled: a lone
    // `use crate;` has no `::` and no `{`.
    if (text.slice(match.index, match.index + 40).includes('::')) continue;
    const crate = match[1] ?? '';
    const line = lineAt(text, match.index);
    const record = addImportRecord(analysis, crate, line, false);
    analysis.bindings.push({
      local: crate,
      imported: '*',
      namespace: true,
      star: false,
      specifier: crate,
      file: analysis.file,
      line,
      dynamic: false,
      lang: 'rs',
    });
    record.boundNames.push(crate);
  }

  const externRe = /\bextern\s+crate\s+([\w-]+)\s*;/g;
  while ((match = externRe.exec(text)) !== null) {
    const crate = match[1] ?? '';
    const line = lineAt(text, match.index);
    addImportRecord(analysis, crate, line, false);
    analysis.bindings.push({
      local: crate,
      imported: '*',
      namespace: true,
      star: false,
      specifier: crate,
      file: analysis.file,
      line,
      dynamic: false,
      lang: 'rs',
    });
  }
}

/* ------------------------------------------------------------------ */
/* Go                                                                  */
/* ------------------------------------------------------------------ */

function goBindingFor(
  analysis: FileAnalysis,
  alias: string | null,
  specifier: string,
  line: number,
): void {
  const record = addImportRecord(analysis, specifier, line, false);
  if (alias === '.') {
    analysis.bindings.push({
      local: '.',
      imported: '*',
      namespace: true,
      star: true,
      specifier,
      file: analysis.file,
      line,
      dynamic: false,
      lang: 'go',
    });
    record.boundNames.push('.');
    return;
  }
  const local = alias ?? lastSegment(specifier);
  analysis.bindings.push({
    local,
    imported: '*',
    namespace: true,
    star: false,
    specifier,
    file: analysis.file,
    line,
    dynamic: false,
    lang: 'go',
  });
  record.boundNames.push(local);
}

function parseGo(analysis: FileAnalysis): void {
  const { text } = analysis;
  let match: RegExpExecArray | null;

  const blockRe = /\bimport\s*\(([^)]*)\)/gs;
  while ((match = blockRe.exec(text)) !== null) {
    const body = match[1] ?? '';
    const blockStart = match.index;
    const entryRe = /(?:(\w+|\.|_)\s+)?"([^"]+)"/g;
    let entry: RegExpExecArray | null;
    while ((entry = entryRe.exec(body)) !== null) {
      goBindingFor(
        analysis,
        entry[1] ?? null,
        entry[2] ?? '',
        lineAt(text, blockStart + entry.index),
      );
    }
  }

  const singleRe = /\bimport\s+(?:(\w+|\.|_)\s+)?"([^"]+)"/g;
  while ((match = singleRe.exec(text)) !== null) {
    goBindingFor(
      analysis,
      match[1] ?? null,
      match[2] ?? '',
      lineAt(text, match.index),
    );
  }
}

/* ------------------------------------------------------------------ */
/* Calls                                                               */
/* ------------------------------------------------------------------ */

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

interface FoundCall {
  line: number;
  symbol: string;
  candidates: string[];
  callText: string;
}

function findCallsForBinding(analysis: FileAnalysis, binding: Binding): FoundCall[] {
  const { text } = analysis;
  const calls: FoundCall[] = [];
  const seen = new Set<string>();

  const push = (index: number, symbol: string, candidates: string[]): void => {
    const line = lineAt(text, index);
    const key = `${line}:${symbol}:${candidates.join(',')}`;
    if (seen.has(key)) return;
    seen.add(key);
    const snippet = text.slice(index, index + 64).split('\n')[0] ?? '';
    calls.push({ line, symbol, candidates, callText: snippet.trim() });
  };

  if (binding.star) {
    // Dot/star import: a bare call can only be attributed when the caller
    // names the affected symbol, which the caller checks against
    // `candidates` — here that candidate is the called name itself.
    const bareRe = /\b([A-Za-z_][\w]*)\s*\(/g;
    let m: RegExpExecArray | null;
    while ((m = bareRe.exec(text)) !== null) {
      const name = m[1];
      if (name === undefined) continue;
      if (['if', 'for', 'while', 'switch', 'return', 'import', 'func'].includes(name)) {
        continue;
      }
      push(m.index, name, [name]);
    }
    return calls;
  }

  const local = escapeRegExp(binding.local);

  // Member / path calls: `local.prop(`, `local.sub.prop(`, `crate::path::fn(`
  const memberRe =
    binding.lang === 'rs'
      ? new RegExp(`\\b${local}((?:::|\\.)[\\w:.-]*?)\\s*\\(`, 'g')
      : new RegExp(`\\b${local}((?:\\.[A-Za-z_$][\\w$]*)+)\\s*\\(`, 'g');
  let m: RegExpExecArray | null;
  while ((m = memberRe.exec(text)) !== null) {
    const chain = m[1] ?? '';
    const parts = chain.split(binding.lang === 'rs' ? /::|\./ : '.').filter(Boolean);
    const symbol = parts[parts.length - 1] ?? binding.local;
    const candidates = [
      ...parts,
      parts.join('.'),
      parts.join('::'),
      ...(binding.imported && binding.imported !== '*'
        ? [binding.imported, `${binding.imported}.${symbol}`, `${binding.imported}::${symbol}`]
        : []),
      binding.local,
    ];
    push(m.index, symbol, candidates);
  }

  // Direct calls: `local(` — but not the import declaration itself.
  const directRe = new RegExp(`\\b${local}\\s*\\(`, 'g');
  while ((m = directRe.exec(text)) !== null) {
    const before = text.slice(Math.max(0, m.index - 24), m.index);
    if (/\b(import|from|use|require\s*=\s*|const\s+|let\s+|var\s+|fn\s+|func\s+)$/.test(before)) {
      continue;
    }
    // For JS, `const {parse} = await import(` is not a call of parse.
    const lineStart = text.lastIndexOf('\n', m.index - 1) + 1;
    const linePrefix = text.slice(lineStart, m.index);
    if (/\b(import|require|use)\b[^()]*$/.test(linePrefix) && binding.lang === 'js') {
      continue;
    }
    if (binding.lang === 'py' && /^\s*(from|import)\b/.test(linePrefix)) continue;
    if (binding.lang === 'rs' && /^\s*use\s+/.test(linePrefix)) continue;
    if (binding.lang === 'go' && /^\s*import\s+/.test(linePrefix)) continue;
    const symbol = binding.imported && binding.imported !== '*' ? binding.imported : binding.local;
    push(m.index, symbol, [
      symbol,
      binding.local,
      ...(binding.imported ? [binding.imported] : []),
    ]);
  }

  return calls;
}

/* ------------------------------------------------------------------ */
/* Source collection                                                   */
/* ------------------------------------------------------------------ */

function analyzeSource(file: string, text: string, lang: Lang): FileAnalysis {
  const analysis: FileAnalysis = {
    file,
    lang,
    text,
    bindings: [],
    imports: [],
    dynamicImports: [],
  };
  if (lang === 'js') parseJavaScript(analysis);
  else if (lang === 'py') parsePython(analysis);
  else if (lang === 'rs') parseRust(analysis);
  else parseGo(analysis);
  return analysis;
}

function collectFromRoot(rootInput: string): FileAnalysis[] {
  const root = resolve(rootInput);
  if (!existsSync(root)) {
    throw new Error(`dep-reachability root not found: ${rootInput}`);
  }
  const stat = statSync(root);
  const files: Array<{ full: string; rel: string }> = [];
  if (stat.isFile()) {
    files.push({ full: root, rel: root.split('\\').pop() ?? root });
  } else {
    const visit = (dir: string, depth: number): void => {
      if (depth > 10) return;
      let entries: string[];
      try {
        entries = readdirSync(dir);
      } catch {
        return;
      }
      for (const entry of entries.sort()) {
        if (SKIP_DIRS.has(entry)) continue;
        const full = join(dir, entry);
        let entryStat;
        try {
          entryStat = statSync(full);
        } catch {
          continue;
        }
        if (entryStat.isDirectory()) visit(full, depth + 1);
        else if (entryStat.isFile() && EXTENSIONS[extname(entry).toLowerCase()]) {
          files.push({ full, rel: relative(root, full).split('\\').join('/') });
        }
      }
    };
    visit(root, 0);
  }

  const analyses: FileAnalysis[] = [];
  for (const file of files) {
    const lang = EXTENSIONS[extname(file.full).toLowerCase()];
    if (!lang) continue;
    let text: string;
    try {
      text = readFileSync(file.full, 'utf8');
    } catch {
      continue;
    }
    if (text.length > 2_000_000) continue;
    analyses.push(analyzeSource(file.rel, text, lang));
  }
  return analyses;
}

function analysesFromTarget(
  target: string | string[] | DepSourceFile[] | DepReachabilityOptions,
): { analyses: FileAnalysis[]; lockfilePackages: string[] } {
  if (Array.isArray(target)) {
    if (target.length > 0 && typeof target[0] === 'object' && target[0] !== null) {
      const sources = target as DepSourceFile[];
      return {
        analyses: sources.map((source) =>
          analyzeSource(
            source.path,
            source.content,
            EXTENSIONS[extname(source.path).toLowerCase()] ?? 'js',
          ),
        ),
        lockfilePackages: [],
      };
    }
    return {
      analyses: (target as string[]).flatMap((root) => collectFromRoot(root)),
      lockfilePackages: [],
    };
  }
  if (typeof target === 'string') {
    return { analyses: collectFromRoot(target), lockfilePackages: [] };
  }
  const options = target;
  const lockfilePackages = options.lockfilePackages ?? [];
  if (options.sourceFiles) {
    return {
      analyses: options.sourceFiles.map((source) =>
        analyzeSource(
          source.path,
          source.content,
          EXTENSIONS[extname(source.path).toLowerCase()] ?? 'js',
        ),
      ),
      lockfilePackages,
    };
  }
  const roots = options.roots ?? (options.root ? [options.root] : ['.']);
  return {
    analyses: roots.flatMap((root) => collectFromRoot(root)),
    lockfilePackages,
  };
}

/* ------------------------------------------------------------------ */
/* Classification                                                      */
/* ------------------------------------------------------------------ */

function normalizeAdvisory(input: DepAdvisoryInput): {
  packageName: string;
  cveId: string;
  affectedSymbols: string[];
} {
  const packageName = input.packageName ?? input.package?.name;
  if (!packageName || packageName.trim() === '') {
    throw new Error(
      'dep-reachability advisory needs a packageName (or package.name)',
    );
  }
  return {
    packageName: packageName.trim(),
    cveId: input.cveId ?? input.id ?? 'unknown-advisory',
    affectedSymbols: input.affectedSymbols ?? [],
  };
}

function lockfileHas(packages: string[], packageName: string): boolean {
  return packages.some(
    (entry) =>
      entry === packageName ||
      entry.toLowerCase() === packageName.toLowerCase() ||
      lastSegment(entry) === lastSegment(packageName),
  );
}

/**
 * Classify dependency advisories against project sources.
 *
 * The second argument is a root directory, a list of roots, in-memory
 * `{path, content}` sources, or an options object (`roots`,
 * `lockfilePackages`, `sourceFiles`). Defaults to the current directory.
 */
export function classifyDepReachability(
  advisories: DepAdvisoryInput[],
  target: string | string[] | DepSourceFile[] | DepReachabilityOptions = '.',
): DepReachabilityResult[] {
  const { analyses, lockfilePackages } = analysesFromTarget(target);
  const allDynamic = analyses.flatMap((analysis) => analysis.dynamicImports);
  const unresolvedDynamic = allDynamic.filter((entry) => entry.unresolved);
  const analysisByFile = new Map(analyses.map((analysis) => [analysis.file, analysis]));

  return advisories.map((input) => {
    const { packageName, cveId, affectedSymbols } = normalizeAdvisory(input);

    const imports: DepImportEvidence[] = [];
    const calls: Array<DepCallEvidence & { candidates: string[] }> = [];

    for (const analysis of analyses) {
      for (const record of analysis.imports) {
        if (!importMatchesPackage(record, packageName)) continue;
        imports.push({
          file: record.file,
          line: record.line,
          specifier: record.specifier,
          dynamic: record.dynamic,
          boundNames: record.boundNames,
          importedNames: record.importedNames,
        });
      }
      for (const binding of analysis.bindings) {
        if (!bindingMatchesPackage(binding, packageName)) continue;
        for (const call of findCallsForBinding(analysis, binding)) {
          // A star/dot import only attributes a bare call when the caller
          // named the affected symbol (or its candidates match).
          if (
            binding.star &&
            affectedSymbols.length > 0 &&
            !call.candidates.some((c) => affectedSymbols.includes(c))
          ) {
            continue;
          }
          calls.push({
            file: analysis.file,
            line: call.line,
            symbol: call.symbol,
            callText: call.callText,
            candidates: call.candidates,
          });
        }
      }
    }

    const qualifyingCalls =
      affectedSymbols.length === 0
        ? calls
        : calls.filter((call) =>
            call.candidates.some((candidate) => affectedSymbols.includes(candidate)),
          );

    const inLockfile = lockfileHas(lockfilePackages, packageName);
    const dynamicImports = allDynamic.filter(
      (entry) =>
        entry.specifier !== null &&
        importMatchesPackage(
          {
            specifier: entry.specifier,
            file: entry.file,
            line: entry.line,
            dynamic: true,
            boundNames: [],
            importedNames: [],
            lang: analysisByFile.get(entry.file)?.lang ?? 'js',
          },
          packageName,
        ),
    );

    let state: DepReachabilityState;
    let reason: string;
    const evidence: string[] = [];
    const firstImport = imports[0];
    const firstCall = qualifyingCalls[0];

    if (firstCall) {
      state = 'reachable';
      reason =
        `imported and called: ${firstCall.file}:${firstCall.line} calls ${firstCall.symbol}(...)` +
        (affectedSymbols.length > 0
          ? `, an affected symbol (${affectedSymbols.join(', ')})`
          : '');
      if (firstImport) {
        evidence.push(
          `import at ${firstImport.file}:${firstImport.line} (${firstImport.specifier})`,
        );
      }
      evidence.push(
        `callsite at ${firstCall.file}:${firstCall.line} (${firstCall.callText})`,
      );
    } else if (imports.length > 0) {
      state = 'present';
      const symbolClause =
        affectedSymbols.length > 0
          ? `but none of the affected symbols (${affectedSymbols.join(', ')}) is called`
          : 'but no call through the import was found';
      reason = `imported at ${firstImport?.file}:${firstImport?.line}, ${symbolClause}`;
      evidence.push(
        ...imports.map(
          (entry) => `import at ${entry.file}:${entry.line} (${entry.specifier})`,
        ),
      );
      evidence.push('no qualifying callsite found in the scanned sources');
    } else if (inLockfile) {
      state = 'present';
      reason =
        'present in the supplied lockfile package set with no import found in the scanned sources';
      evidence.push('named in lockfilePackages supplied by the caller');
      evidence.push(
        `no import or callsite in ${analyses.length} scanned source file(s)`,
      );
    } else if (unresolvedDynamic.length > 0) {
      state = 'unknown';
      reason =
        'not imported as far as static analysis can see, but an unresolved dynamic import could load it';
      evidence.push(
        ...unresolvedDynamic
          .slice(0, 5)
          .map((entry) => `unresolved dynamic import at ${entry.file}:${entry.line}`),
      );
      evidence.push(
        `no static import of ${packageName} in ${analyses.length} scanned source file(s)`,
      );
    } else if (analyses.length === 0) {
      state = 'unknown';
      reason = 'no source files were scanned, so absence proves nothing';
      evidence.push('0 source files scanned');
    } else {
      state = 'unreachable';
      const dynClause =
        allDynamic.length > 0
          ? `dynamic imports checked: ${allDynamic
              .map((entry) => `${entry.file}:${entry.line}${entry.specifier ? ` (${entry.specifier})` : ''}`)
              .slice(0, 5)
              .join('; ')}`
          : 'no dynamic imports found';
      reason = `never imported in the scanned roots (${dynClause}); not in the supplied lockfile set`;
      evidence.push(
        `no import of ${packageName} in ${analyses.length} scanned source file(s)`,
      );
      evidence.push(dynClause);
    }

    return {
      packageName,
      cveId,
      advisoryId: cveId,
      state,
      classification: state,
      affectedSymbols,
      reason,
      imports,
      calls: qualifyingCalls.map(({ candidates: _candidates, ...rest }) => rest),
      dynamicImports,
      unresolvedDynamicImports: unresolvedDynamic,
      filesScanned: analyses.length,
      evidence,
    };
  });
}

export { classifyDepReachability as classifyDependencyReachability };
export { classifyDepReachability as assessDepReachability };
