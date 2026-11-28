/**
 * Turning a suite's descriptor into a tree on disk.
 *
 * The rule this module exists to keep: **a number from a suite we did not pin
 * is not a number.** So every materialisation records what it read — the commit
 * — and a digest over the normalised tree, and a run whose digest does not
 * match its descriptor's refuses rather than scoring something else.
 *
 * Suites are large and are never committed: OWASP is GPL and Juliet is CC0, and
 * neither is ours to redistribute. They are fetched once into
 * `~/.arniko/suites/` (a bare mirror, then `git archive`), which also means a
 * second run costs a checkout rather than a download, and nothing in the
 * scanned tree reveals a `.git` directory or a fix commit to the scanner.
 */

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { SuiteRules, SuiteSource } from './suite.js';

export interface Materialised {
  /** Directory the scan reads, absolute. */
  root: string;
  /** Exactly what was read: a commit sha for a git source, else the path. */
  commit: string | null;
  /** sha256 over the normalised tree. */
  digest: string;
  /** File extensions present that no scanner in this run claims. */
  unsupported: string[];
  /** True when the tree was already there and nothing was fetched. */
  cached: boolean;
}

export class FixtureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FixtureError';
  }
}

/** Where suites are cached. Overridable so a test does not touch a real home. */
export function suiteCacheRoot(env: NodeJS.ProcessEnv = process.env): string {
  const configured = env['ARNIKO_SUITE_CACHE']?.trim();
  if (configured) return resolve(configured);
  return join(homedir(), '.arniko', 'suites');
}

function slug(text: string): string {
  return text.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60).toLowerCase();
}

/** `git` with its stderr as the message, so a failure names what git said. */
function git(args: string[], cwd: string | null): Promise<string> {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn('git', args, { cwd: cwd ?? undefined, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on('error', (error) => rejectRun(new FixtureError(`git ${args.join(' ')} could not start: ${error.message}`)));
    child.on('close', (code) => {
      if (code === 0) resolveRun(stdout);
      else rejectRun(new FixtureError(`git ${args.join(' ')} exited ${code}: ${stderr.trim().split('\n').slice(-1)[0] ?? ''}`));
    });
  });
}

/**
 * Pipes `git archive <commit>` into `tar -x` in the destination.
 *
 * A stream rather than a buffer: a Juliet zip is tens of megabytes, and holding
 * it in memory to write it out again serves nothing.
 */
function archiveCommit(mirror: string, commit: string, into: string): Promise<void> {
  return new Promise((resolveRun, rejectRun) => {
    mkdirSync(into, { recursive: true });
    const source = spawn('git', ['-C', mirror, 'archive', '--format=tar', commit], { stdio: ['ignore', 'pipe', 'pipe'] });
    const tar = spawn('tar', ['-x', '-C', into], { stdio: ['pipe', 'ignore', 'pipe'] });
    let sourceErr = '';
    let tarErr = '';
    source.stderr.on('data', (chunk: Buffer) => {
      sourceErr += chunk.toString();
    });
    tar.stderr.on('data', (chunk: Buffer) => {
      tarErr += chunk.toString();
    });
    source.on('error', (error) => rejectRun(new FixtureError(`git archive could not start: ${error.message}`)));
    tar.on('error', (error) => rejectRun(new FixtureError(`tar could not start: ${error.message}`)));
    source.stdout.pipe(tar.stdin);
    let pending = 2;
    const settle = (): void => {
      pending -= 1;
      if (pending > 0) return;
      if (tarErr.trim() !== '') {
        rejectRun(new FixtureError(`tar failed: ${tarErr.trim()}`));
        return;
      }
      if (sourceErr.trim() !== '') {
        rejectRun(new FixtureError(`git archive failed: ${sourceErr.trim()}`));
        return;
      }
      resolveRun();
    };
    source.on('close', (code) => {
      if (code !== 0) rejectRun(new FixtureError(`git archive exited ${code}: ${sourceErr.trim()}`));
      else settle();
    });
    tar.on('close', settle);
  });
}

/** A bare mirror of `repo`, fetched once and reused. */
async function mirrorOf(repo: string, cache: string): Promise<string> {
  mkdirSync(cache, { recursive: true });
  const path = join(cache, 'repos', `${slug(repo.split('/').slice(-2).join('-').replace(/\.git$/, ''))}.git`);
  if (!existsSync(path)) {
    await git(['clone', '--bare', '--quiet', repo, path], null);
    return path;
  }
  return path;
}

function hasCommit(mirror: string, commit: string): Promise<boolean> {
  return git(['cat-file', '-e', `${commit}^{commit}`], mirror)
    .then(() => true)
    .catch(() => false);
}

/** True when any file is too large for `treeDigest` to hash by content. */
function hasLargeFile(root: string): boolean {
  for (const file of walkFiles(root)) {
    try {
      if (statSync(join(root, file)).size > 4 * 1024 * 1024) return true;
    } catch {
      return true;
    }
  }
  return false;
}

/** Every regular file under a tree, sorted, relative to it. */
function walkFiles(root: string, into: string[] = [], base = root): string[] {
  for (const entry of readdirSync(root, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const abs = join(root, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === '.git') continue;
      walkFiles(abs, into, base);
      continue;
    }
    if (!entry.isFile()) continue;
    into.push(relative(base, abs).split(sep).join('/'));
  }
  return into;
}

/**
 * A digest over the tree's paths and contents, not its mtimes.
 *
 * Two checkouts of the same commit must produce the same digest, and two
 * different commits must not, which is exactly what a reader comparing two
 * results files needs to know.
 */
export function treeDigest(root: string): string {
  const hash = createHash('sha256');
  for (const file of walkFiles(root).sort()) {
    const abs = join(root, file);
    const size = statSync(abs).size;
    if (size > 4 * 1024 * 1024) {
      // Large files are hashed by size only, and named, so the digest stays
      // cheap without going silent about them.
      hash.update(`large\0${file}\0${size}\n`);
      continue;
    }
    hash.update(`file\0${file}\0${createHash('sha256').update(readFileSync(abs)).digest('hex')}\n`);
  }
  return `sha256:${hash.digest('hex')}`;
}

const EXTENSION_OF: Record<string, string[]> = {
  python: ['.py'],
  java: ['.java'],
  'c/c++': ['.c', '.cpp', '.h', '.hpp'],
  javascript: ['.js', '.jsx', '.mjs', '.cjs'],
  typescript: ['.ts', '.tsx'],
};

/**
 * The languages present in a tree that no scanner in this run claims.
 *
 * This is what lets the report say "java: not analysed" instead of publishing a
 * low evidence rate that reads as a weakness rather than a gap. Only source
 * extensions count, and only ones this harness knows how to name: a suite full
 * of `.xsl` files is not a coverage gap, it is a suite full of templates.
 */
export function unsupportedLanguages(root: string, analysed: string[]): string[] {
  const claimed = new Set<string>();
  for (const language of analysed) {
    for (const extension of EXTENSION_OF[language] ?? []) claimed.add(extension);
  }
  const present = new Set<string>();
  for (const file of walkFiles(root)) {
    const dot = file.lastIndexOf('.');
    if (dot < 0) continue;
    const extension = file.slice(dot).toLowerCase();
    if (!claimed.has(extension)) present.add(extension);
  }
  const out: string[] = [];
  for (const [language, extensions] of Object.entries(EXTENSION_OF)) {
    if (analysed.includes(language)) continue;
    if (extensions.some((extension) => present.has(extension))) out.push(language);
  }
  return out.sort();
}

export interface MaterialiseOptions {
  /** The suite id, used to name the cache entry. */
  id: string;
  source: SuiteSource;
  /** Where the tree is written. Defaults to the cache; a test passes a temp dir. */
  into?: string;
  cache?: string;
  /** Languages this run can analyse, for the coverage note. */
  analysed?: string[];
  /** Reuse a tree already at `into` instead of exporting again. */
  reuse?: boolean;
}

/**
 * Materialises a suite's target.
 *
 * `git` sources are exported from a bare mirror at the pinned commit, so the
 * scanned tree has no history in it and the vulnerable state is a fact rather
 * than a guess. A `directory` source is read in place: it is for a suite that
 * already lives on disk, and for the synthetic fixtures the harness's own tests
 * drive.
 */
export async function materialise(options: MaterialiseOptions): Promise<Materialised> {
  const analysed = options.analysed ?? ['python', 'java', 'javascript', 'typescript'];
  if (options.source.kind === 'directory') {
    const root = resolve(options.source.path);
    if (!existsSync(root)) throw new FixtureError(`suite directory '${root}' does not exist`);
    return {
      root,
      commit: null,
      digest: treeDigest(root),
      unsupported: unsupportedLanguages(root, analysed),
      cached: true,
    };
  }

  const cache = options.cache ?? suiteCacheRoot();
  const into = options.into ?? join(cache, options.id, 'tree');
  const stampPath = join(dirname(into), 'tree.json');
  if (options.reuse !== false && existsSync(into) && existsSync(stampPath)) {
    const stamp = JSON.parse(readFileSync(stampPath, 'utf8')) as { commit?: string; digest?: string };
    if (stamp.commit === options.source.commit && typeof stamp.digest === 'string') {
      // Re-hash rather than trusting the stamp: a cached tree can be edited in
      // place, and publishing the pinned commit's digest over altered rules
      // would make two different configurations look identical.
      // A tree holding a file too large to content-hash cannot be checked by
      // its digest alone, so it is exported again rather than reused on trust.
      if (!hasLargeFile(into) && treeDigest(into) === stamp.digest) {
        return { root: into, commit: options.source.commit, digest: stamp.digest, unsupported: unsupportedLanguages(into, analysed), cached: true };
      }
    }
  }

  const mirror = await mirrorOf(options.source.repo, cache);
  if (!(await hasCommit(mirror, options.source.commit))) {
    await git(['fetch', '--quiet', 'origin', options.source.commit], mirror).catch(async () => {
      await git(['fetch', '--quiet', '--tags', 'origin'], mirror);
    });
  }
  if (!(await hasCommit(mirror, options.source.commit))) {
    throw new FixtureError(`commit ${options.source.commit} is not in ${options.source.repo}; the descriptor is pinned to something that no longer exists`);
  }

  mkdirSync(dirname(into), { recursive: true });
  const scratch = `${into}.partial`;
  mkdirSync(scratch, { recursive: true });
  await archiveCommit(mirror, options.source.commit, scratch);
  // Replace rather than merge: a tree left over from another commit would make
  // the digest describe a mixture nobody scored.
  rmSync(into, { recursive: true, force: true });
  renameSync(scratch, into);

  const digest = treeDigest(into);
  mkdirSync(dirname(stampPath), { recursive: true });
  writeFileSync(stampPath, `${JSON.stringify({ commit: options.source.commit, digest }, null, 2)}\n`);
  return { root: into, commit: options.source.commit, digest, unsupported: unsupportedLanguages(into, analysed), cached: false };
}

/** A pack committed in this repository, and what its own header says it is. */
export interface ExtraPackRecord {
  id: string;
  version: string;
  /** Repository-relative path, as the descriptor names it. */
  path: string;
  digest: string;
}

/**
 * Reads a committed pack's `# pack:` and `# version:` header.
 *
 * The descriptor names a version and the file declares one, and a run refuses
 * when they disagree: a result that cites `arniko-crypto-java 1.0.0` has to be
 * reproducible from the file carrying that version, or the citation is noise.
 */
export function readPackHeader(file: string): { id: string; version: string } {
  const text = readFileSync(file, 'utf8');
  const header = /^\s*#\s*pack:\s*(\S+)\s*$/m.exec(text);
  const version = /^\s*#\s*version:\s*(\S+)\s*$/m.exec(text);
  if (!header || !version) throw new FixtureError(`${file} carries no '# pack:' and '# version:' header, so it cannot be cited`);
  return { id: header[1] ?? '', version: version[1] ?? '' };
}

/**
 * A rule pack, exported at its pinned commit, beside the suite cache.
 *
 * `roots` is one `--config` per directory: opengrep takes several, and joining
 * them into one string would make it read a path that does not exist.
 *
 * `rules.extra` packs come from this repository rather than from the registry,
 * so the configuration a suite number describes is the pinned pack *plus* the
 * rules we wrote and can defend. Their contents are folded into the returned
 * digest, which is what a result cites.
 */
export async function materialiseRules(options: {
  id: string;
  rules: SuiteRules;
  cache?: string;
  /** Repository root `rules.extra` paths are relative to. Defaults to this checkout. */
  root?: string;
}): Promise<{ roots: string[]; labels: string[]; digest: string; source: string; packs: ExtraPackRecord[] }> {
  const cache = options.cache ?? suiteCacheRoot();
  const into = join(cache, 'rules', options.id);
  const repo = options.root ?? fileURLToPath(new URL('../..', import.meta.url));
  // A pack committed here is named by its path inside the repository, the same
  // way `extra` packs are: the report then says `path:rules/first-party` on
  // every machine, and the run finds the rules wherever the checkout is.
  const pack =
    options.rules.kind === 'directory' && !isAbsolute(options.rules.path)
      ? { kind: 'directory' as const, path: join(repo, options.rules.path) }
      : options.rules;
  const tree = await materialise({ id: `rules-${options.id}`, source: pack, into, cache });
  const subdirs = options.rules.subdirs ?? [''];
  const roots: string[] = [];
  // What ran, named the way a reader can check rather than by the absolute path
  // it happened to live at on this machine.
  const labels: string[] = [];
  const missing: string[] = [];
  for (const subdir of subdirs) {
    const root = join(tree.root, subdir);
    if (!existsSync(root)) {
      missing.push(subdir);
      continue;
    }
    roots.push(root);
    // A directory pack is named by its path in the repository; a git pack with
    // no subdirectories is named as the whole pack, because its path is a cache
    // directory on this machine and means nothing to a reader.
    labels.push(subdir === '' ? (options.rules.kind === 'directory' ? options.rules.path : '<the whole pack>') : subdir);
  }
  if (roots.length === 0) {
    throw new FixtureError(`rule pack ${options.id} has none of ${missing.join(', ')}`);
  }

  const packs: ExtraPackRecord[] = [];
  for (const pack of options.rules.extra ?? []) {
    const file = join(repo, pack.path);
    if (!existsSync(file)) throw new FixtureError(`the suite names rule pack '${pack.id}' at ${pack.path}, which is not in this checkout`);
    const declared = readPackHeader(file);
    if (declared.id !== pack.id || declared.version !== pack.version) {
      throw new FixtureError(
        `${pack.path} declares '${declared.id} ${declared.version}' but the suite descriptor names '${pack.id} ${pack.version}'; a number that cites a version the file does not carry is not reproducible`,
      );
    }
    roots.push(file);
    labels.push(pack.path);
    packs.push({
      id: declared.id,
      version: declared.version,
      path: pack.path,
      digest: `sha256:${createHash('sha256').update(readFileSync(file)).digest('hex')}`,
    });
  }

  const registry = options.rules.kind === 'git' ? `gitsha:${options.rules.commit}` : `path:${options.rules.path}`;
  const source = packs.length === 0 ? registry : `${registry}+${packs.map((pack) => `pack:${pack.id}@${pack.version}`).join('+')}`;
  const digest =
    packs.length === 0
      ? tree.digest
      : `sha256:${createHash('sha256')
          .update([tree.digest, ...packs.map((pack) => `${pack.path}\0${pack.digest}`)].join('\n'))
          .digest('hex')}`;
  return { roots, labels, digest, source, packs };
}
