/**
 * The files a check reads, and the record of what it read.
 *
 * The record is the point. A check that reports nothing after reading nothing has
 * not found the tree clean; it has failed to look, and these are the two states
 * the product is not allowed to confuse. `FileSet` counts every file it opened so
 * the engine can tell the difference, and it refuses a path that leaves the
 * target rather than reading it.
 */

import { promises as fs, type Dirent } from 'node:fs';
import path from 'node:path';
import { compileGlobs, matchesAny } from './glob.js';

/** A file larger than this is reported as skipped, never read as empty. */
const DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024;

/** Past this many files the walk stops and the check fails: a truncated tree is not a clean one. */
const DEFAULT_MAX_FILES = 50_000;

/** Directories never walked. A check names what it wants; these are never wanted. */
const SKIP_DIRECTORIES = new Set(['.git', 'node_modules', '.arniko']);

export class UnreadableFileError extends Error {}

export class BinaryFileError extends Error {}

export class TooManyFilesError extends Error {}

export interface FileSetOptions {
  maxFileBytes?: number;
  maxFiles?: number;
  /** A listing already walked for the same target, shared by every check in a run. */
  listing?: Promise<string[]>;
}

export class FileSet {
  private readonly root: string;
  private readonly maxFileBytes: number;
  private readonly maxFiles: number;
  private listing: Promise<string[]> | null = null;
  private readonly readFiles = new Set<string>();
  private readonly lineCounts = new Map<string, number>();
  private readonly matched = new Map<string, string[]>();

  constructor(root: string, options: FileSetOptions = {}) {
    this.root = path.resolve(root);
    this.maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
    this.maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
    this.listing = options.listing ?? null;
  }

  get target(): string {
    return this.root;
  }

  /** How many distinct files this check has opened. */
  get reads(): number {
    return this.readFiles.size;
  }

  get examined(): readonly string[] {
    return [...this.readFiles].sort();
  }

  /** Every regular file under the target, as forward-slash relative paths, sorted. */
  async list(): Promise<string[]> {
    this.listing ??= this.walk();
    return this.listing;
  }

  /** The files matching any include pattern and no exclude pattern, sorted. */
  async match(include: readonly string[], exclude: readonly string[] = []): Promise<string[]> {
    const key = JSON.stringify([include, exclude]);
    const cached = this.matched.get(key);
    if (cached) return cached;

    let includePatterns: RegExp[];
    let excludePatterns: RegExp[];
    try {
      includePatterns = compileGlobs(include);
      excludePatterns = compileGlobs(exclude);
    } catch (error) {
      throw new UnreadableFileError(error instanceof Error ? error.message : String(error));
    }
    if (includePatterns.length === 0) {
      throw new UnreadableFileError('no include pattern was given, so no file could be selected');
    }

    const files = (await this.list())
      .filter((file) => matchesAny(file, includePatterns) && !matchesAny(file, excludePatterns))
      .sort();
    this.matched.set(key, files);
    return files;
  }

  /** Reads one file as UTF-8. Records the read only when the read succeeded. */
  async read(relativePath: string): Promise<string> {
    const absolute = this.resolve(relativePath);
    let stat: Awaited<ReturnType<typeof fs.lstat>>;
    try {
      stat = await fs.lstat(absolute);
    } catch (error) {
      throw new UnreadableFileError(
        `${relativePath} could not be read: ${error instanceof Error ? error.message : String(error)}`
      );
    }
    if (stat.isSymbolicLink()) {
      throw new UnreadableFileError(`${relativePath} is a symlink; a check reads only files inside the target`);
    }
    if (!stat.isFile()) throw new UnreadableFileError(`${relativePath} is not a regular file`);
    if (stat.size > this.maxFileBytes) {
      throw new UnreadableFileError(
        `${relativePath} is ${stat.size} bytes, past the ${this.maxFileBytes}-byte limit a check may read`
      );
    }

    let buffer: Buffer;
    try {
      buffer = await fs.readFile(absolute);
    } catch (error) {
      throw new UnreadableFileError(
        `${relativePath} could not be read: ${error instanceof Error ? error.message : String(error)}`
      );
    }
    if (buffer.includes(0)) throw new BinaryFileError(`${relativePath} is binary`);

    const text = buffer.toString('utf8');
    this.readFiles.add(relativePath);
    this.lineCounts.set(relativePath, text.split('\n').length);
    return text;
  }

  /**
   * How many lines a file the run read holds. Zero for a file it did not read.
   *
   * A finding on a line past the end of the file is a location nobody can open,
   * so the plugin runtime refuses one against this count rather than trusting the
   * number the check wrote.
   */
  lineCount(relativePath: string): number {
    return this.lineCounts.get(relativePath) ?? 0;
  }

  async exists(relativePath: string): Promise<boolean> {
    try {
      const stat = await fs.lstat(this.resolve(relativePath));
      return stat.isFile() && !stat.isSymbolicLink();
    } catch {
      return false;
    }
  }

  /** Paths matching a single glob, for a plugin that names its own. */
  async glob(pattern: string): Promise<string[]> {
    return this.match([pattern]);
  }

  private resolve(relativePath: string): string {
    const absolute = path.resolve(this.root, relativePath);
    const relative = path.relative(this.root, absolute);
    if (relative.startsWith('..') || path.isAbsolute(relative)) {
      throw new UnreadableFileError(`${relativePath} is outside the scan target`);
    }
    return absolute;
  }

  private async walk(): Promise<string[]> {
    const files: string[] = [];
    const queue: string[] = [''];
    while (queue.length > 0) {
      const directory = queue.pop() ?? '';
      let entries: Dirent[];
      try {
        entries = (await fs.readdir(path.join(this.root, directory), { withFileTypes: true })) as Dirent[];
      } catch (error) {
        throw new UnreadableFileError(
          `the target could not be walked at '${directory || '.'}': ${
            error instanceof Error ? error.message : String(error)
          }`
        );
      }
      for (const entry of entries) {
        // Symlinks are not followed: a link out of the tree is not part of it,
        // and following one could loop.
        const relative = directory ? `${directory}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          if (!SKIP_DIRECTORIES.has(entry.name)) queue.push(relative);
          continue;
        }
        if (!entry.isFile()) continue;
        files.push(relative);
        if (files.length > this.maxFiles) {
          throw new TooManyFilesError(
            `the target holds more than ${this.maxFiles} files, so no check over it can be complete`
          );
        }
      }
    }
    return files.sort();
  }
}
