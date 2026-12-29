/**
 * What the scan was wired to read, file by file.
 *
 * The contract says how many scanners completed. It cannot say how much of the
 * tree that covered, and "no findings" without that denominator is the claim
 * this module exists to qualify. So every file in the head tree lands in exactly
 * one bucket:
 *
 * - **analysed**: a scanner that completed is wired for this file's kind.
 *   "Wired for" is not "parsed": a secret scanner reading a `.ts` file counts
 *   for secrecy and not for data flow, which is why the table below names
 *   families per scanner rather than one boolean.
 * - **not analysed**, with the cause: the path is one Arniko skips (vendored or
 *   generated code), it is a submodule, the kind is not text, the kind is a
 *   source type no registered scanner is wired for, or the only scanners that
 *   cover the kind did not complete.
 *
 * `FAMILIES_BY_SCANNER` is exhaustive over the registry and a test holds it
 * there: an adapter added without a row reports every file it would have read as
 * unread, which is loud enough to be noticed and safe enough not to be a false
 * clean.
 */

import { extname, basename } from 'node:path';
import { shouldSkipDir } from '../graph/languages.js';
import type { AnalysedGap, FileCensus, FileFamily } from './types.js';

/**
 * What each scanner reads, by file kind. A scanner absent from this table is
 * assumed to read code and config, because a registered adapter the orchestrator
 * ran over a repository did look at source; `tests/ci/census.test.ts` keeps the
 * table exhaustive so the assumption never carries weight.
 */
const FAMILIES_BY_SCANNER: Record<string, FileFamily[]> = {
  // Static analysis and secrets cover source.
  opengrep: ['code', 'config'],
  bearer: ['code'],
  bandit: ['code'],
  codeql: ['code'],
  snyk: ['code', 'config'],
  // Secret scanners read every text file, code included.
  'arniko-secrets': ['text', 'code', 'config'],
  betterleaks: ['text', 'code', 'config'],
  trufflehog: ['text', 'code', 'config'],
  // Dependency and infrastructure scanning reads manifests and IaC.
  trivy: ['config', 'manifest'],
  grype: ['config', 'manifest'],
  'osv-scanner': ['config', 'manifest'],
  syft: ['config', 'manifest'],
  // Repository posture is read from git history and the hosting API, not from
  // the files in the tree.
  scorecard: [],
  gosec: ['code'],
  detekt: ['code'],
  spotbugs: ['code'],
  checkov: ['config', 'manifest'],
  // KICS reads infrastructure files, not source: a check matches a Terraform,
  // Kubernetes or Dockerfile resource.
  kics: ['config'],
  'arniko-iac': ['config', 'manifest'],
  socket: ['config', 'manifest'],
  'owasp-dependency-check': ['config', 'manifest'],
  // The first-party matcher reads lockfiles and manifests and nothing else: it
  // never parses source, so a tree of only code is a run it has no opinion about.
  dependencies: ['config', 'manifest'],
  // A customer's bundle can read source or config, and which one is the
  // customer's decision. Text is the honest floor: a check may match anything it
  // can read, and nothing here claims it parsed source.
  custom: ['text', 'config'],
  // Runtime, attestation and model-target scanners read no repository file.
  falco: [],
  'slsa-model': [],
  'tool-attestation': [],
  'owasp-llm-top10': [],
  'agentic-security': [],
  'indirect-injection': [],
  'llm-guard': [],
  garak: [],
  nemoGuardrails: [],
  purpleLlama: [],
  promptfoo: [],
  rebuff: [],
  deepteam: [],
  vigil: [],
};

/** Source files, by extension, without the dot. */
const CODE_EXTENSIONS = new Set([
  'ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'mts', 'cts', 'py', 'go', 'java', 'rb', 'php', 'cs',
  'rs', 'c', 'h', 'cc', 'cpp', 'cxx', 'hpp', 'kt', 'kts', 'swift', 'scala', 'sh', 'bash', 'zsh',
  'ps1', 'pl', 'lua', 'ex', 'exs', 'erl', 'hs', 'clj', 'fs', 'vb', 'dart', 'hack', 'sol', 'r', 'jl', 'scm', 'ss', 'sld', 'jsonnet', 'libsonnet', 'circom', 'cairo', 'move',
  'groovy', 'sql', 'vue', 'svelte', 'astro',
]);

/** Manifests, IaC and machine-readable configuration. */
const CONFIG_EXTENSIONS = new Set([
  'yml', 'yaml', 'json', 'jsonc', 'json5', 'toml', 'ini', 'cfg', 'conf', 'properties', 'env',
  'tf', 'tfvars', 'hcl', 'lock', 'sum', 'mod', 'xml', 'csproj', 'props', 'targets', 'plist',
  'bicep', 'nimble', 'gradle', 'nix', 'proto', 'graphql', 'gql',
]);

/** Lockfiles and dependency sums: a dependency scanner reads these and nothing else here. */
const LOCK_EXTENSIONS = new Set(['lock', 'sum']);

/** Prose and markup: secret scanners read it, static analysis does not. */
const TEXT_EXTENSIONS = new Set(['md', 'mdx', 'rst', 'txt', 'adoc', 'svg', 'csv', 'tsv']);

/** Kinds no scanner here reads: media, archives, fonts, executables, model weights. */
const ARTIFACT_EXTENSIONS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'bmp', 'tif', 'tiff', 'psd', 'pdf',
  'zip', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'jar', 'war', 'whl', 'egg',
  'so', 'dylib', 'dll', 'exe', 'bin', 'o', 'a', 'class', 'pyc', 'pyo', 'wasm',
  'woff', 'woff2', 'ttf', 'otf', 'eot',
  'mp3', 'mp4', 'mov', 'avi', 'mkv', 'wav', 'ogg', 'flac', 'webm',
  'db', 'sqlite', 'sqlite3', 'parquet', 'avro', 'pkl', 'pickle', 'dat',
  'npy', 'npz', 'onnx', 'pt', 'pth', 'h5', 'safetensors', 'iso', 'dmg', 'deb', 'rpm',
]);

/** Extensionless files that are code: build recipes and scripts Arniko reads as source. */
const CODE_BASENAMES = new Set(['makefile', 'rakefile', 'procfile', 'jenkinsfile', 'vagrantfile', 'brewfile']);

/**
 * Build files every scanner in the set can read: source to a pattern matcher,
 * configuration to an infrastructure scanner.
 */
const BUILD_BASENAMES = new Set(['dockerfile', 'containerfile']);

/**
 * Dependency manifests. Their extension would otherwise hide them —
 * `requirements.txt` is prose by its extension and a dependency list in fact —
 * and a dependency scanner reads them while reading no other `.txt`.
 */
const MANIFEST_BASENAMES = new Set([
  'requirements.txt',
  'requirements-dev.txt',
  'pipfile',
  'pipfile.lock',
  'poetry.lock',
  'gemfile',
  'gemfile.lock',
  'podfile',
  'podfile.lock',
  'go.mod',
  'go.sum',
  'composer.lock',
  'mix.lock',
  'cargo.lock',
  'paket.lock',
  'packages.lock.json',
]);

/** Extensionless files that are text a secret scanner reads. */
const TEXT_BASENAMES = new Set(['license', 'licence', 'notice', 'readme', 'changelog', 'authors', 'contributors', 'copying']);

function extensionOf(path: string): string {
  const name = basename(path).toLowerCase();
  if (name.startsWith('.env')) return 'env';
  const extension = extname(name);
  return extension.startsWith('.') ? extension.slice(1) : '';
}

/** The kinds of file a path is, for the purpose of which scanners read it. */
export function familiesOf(path: string): FileFamily[] {
  const name = basename(path).toLowerCase();
  if (name.startsWith('.')) {
    return name.startsWith('.env') ? ['config'] : ['text'];
  }
  if (CODE_BASENAMES.has(name)) return ['code'];
  if (BUILD_BASENAMES.has(name)) return ['code', 'config'];
  if (MANIFEST_BASENAMES.has(name)) return ['manifest', 'text'];
  if (TEXT_BASENAMES.has(name)) return ['text'];

  const extension = extensionOf(path);
  if (extension === '') return ['text'];
  if (CODE_EXTENSIONS.has(extension)) return ['code', 'text'];
  if (LOCK_EXTENSIONS.has(extension)) return ['manifest', 'text'];
  if (CONFIG_EXTENSIONS.has(extension)) return ['config', 'text'];
  if (TEXT_EXTENSIONS.has(extension)) return ['text'];
  if (ARTIFACT_EXTENSIONS.has(extension)) return [];
  // An extension nobody here recognises is not text until something says so.
  return [];
}

/** True when the path sits inside a directory Arniko skips, relative to the root. */
export function isExcludedPath(path: string): boolean {
  return path.split('/').slice(0, -1).some((segment) => shouldSkipDir(segment));
}

export function familiesForScanner(id: string): FileFamily[] {
  return FAMILIES_BY_SCANNER[id] ?? ['code', 'config'];
}

/** The scanners this table has a row for. A test holds it equal to the registry. */
export function declaredScanners(): string[] {
  return Object.keys(FAMILIES_BY_SCANNER).sort();
}

export interface CensusInput {
  /** Every file in the commit, repo-relative, as git lists them. */
  paths: string[];
  /**
   * What `git archive` actually unpacked. `.gitattributes` can carry
   * `export-ignore`, which leaves a committed file out of the tree the scanners
   * read; without this the census would count it as read.
   */
  unpacked?: ReadonlySet<string>;
  /** Scanner ids that completed in the run this census describes. */
  completed: ReadonlySet<string>;
  /**
   * Paths the tree records as a submodule. `git archive` leaves them out and a
   * scanner cannot read one, but that is not the same cause as `export-ignore`,
   * and a census that gave the wrong cause would be inventing an explanation.
   */
  submodules?: ReadonlySet<string>;
}

interface ReaderIndex {
  scanners: Set<string>;
}

/**
 * The census. `readers()` answers "which completed scanners were wired to read
 * this path", which is what a disappearance needs: a finding that vanished from a
 * file no scanner read is not a fix.
 */
export function censusFiles(input: CensusInput): FileCensus {
  const readerIndex = new Map<string, ReaderIndex>();
  for (const id of input.completed) {
    const families = familiesForScanner(id);
    if (families.length === 0) continue;
    for (const family of families) {
      const bucket = readerIndex.get(family) ?? { scanners: new Set<string>() };
      bucket.scanners.add(id);
      readerIndex.set(family, bucket);
    }
  }

  const gaps = new Map<AnalysedGap['reason'], AnalysedGap>();

  const gap = (reason: AnalysedGap['reason']): AnalysedGap => {
    const existing = gaps.get(reason);
    if (existing) return existing;
    const created: AnalysedGap = { reason, count: 0, extensions: [], examples: [] };
    gaps.set(reason, created);
    return created;
  };

  const record = (reason: AnalysedGap['reason'], path: string): void => {
    const entry = gap(reason);
    entry.count += 1;
    if (entry.examples.length < 3) entry.examples.push(path);
    const extension = extensionOf(path) || '(none)';
    entry.extensions.push(extension);
  };

  const unpacked = input.unpacked;
  const readable = (path: string): boolean => unpacked === undefined || unpacked.has(path);

  let analysed = 0;
  for (const path of input.paths) {
    if (isExcludedPath(path)) {
      record('excluded_path', path);
      continue;
    }
    if (input.submodules?.has(path)) {
      record('submodule', path);
      continue;
    }
    if (!readable(path)) {
      record('not_unpacked', path);
      continue;
    }
    const families = familiesOf(path);
    if (families.length === 0) {
      record(ARTIFACT_EXTENSIONS.has(extensionOf(path)) ? 'not_text' : 'unsupported_type', path);
      continue;
    }
    if (families.some((family) => (readerIndex.get(family)?.scanners.size ?? 0) > 0)) {
      analysed += 1;
      continue;
    }
    record('no_completed_scanner', path);
  }

  for (const entry of gaps.values()) {
    entry.extensions = [...new Set(entry.extensions)].sort();
  }

  const readers = (path: string): ReadonlySet<string> => {
    const found = new Set<string>();
    if (!readable(path)) return found;
    for (const family of familiesOf(path)) {
      for (const id of readerIndex.get(family)?.scanners ?? []) found.add(id);
    }
    return found;
  };

  return {
    total: input.paths.length,
    analysed,
    gaps: [...gaps.values()].sort((a, b) => a.reason.localeCompare(b.reason)),
    readers,
  };
}
