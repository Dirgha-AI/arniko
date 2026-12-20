/**
 * The small file interface the supply-chain checks read through.
 *
 * On disk the tree is the repository. In a test it is a map of path to text, so
 * a fixture can describe a workflow or a changelog without building a directory
 * tree first. Paths always use `/`, whatever the platform's separator is.
 */

import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';

export interface RepoFiles {
  read(path: string): Promise<string | null>;
  exists(path: string): Promise<boolean>;
  /** Every file under `dir`, recursively, as `/`-separated paths. */
  list(dir?: string): Promise<string[]>;
}

/** Directories that are build output, dependencies or history, never the tree itself. */
const SKIPPED_DIRECTORIES = new Set([
  '.git',
  '.pnpm-store',
  'coverage',
  'dist',
  'dist-pkg',
  'native',
  'node_modules',
  'target',
]);

export function diskFiles(root: string): RepoFiles {
  const absolute = (path: string) => join(root, path);
  return {
    async read(path) {
      try {
        return await readFile(absolute(path), 'utf8');
      } catch {
        return null;
      }
    },
    async exists(path) {
      try {
        await stat(absolute(path));
        return true;
      } catch {
        return false;
      }
    },
    async list(dir = '') {
      const found: string[] = [];
      const start = (dir === '.' ? '' : dir.replace(/^\.\//, '')).replace(/\/$/, '');
      const walk = async (relative: string): Promise<void> => {
        let entries;
        try {
          entries = await readdir(absolute(relative), { withFileTypes: true });
        } catch {
          return;
        }
        for (const entry of entries) {
          const child = relative ? `${relative}/${entry.name}` : entry.name;
          if (entry.isDirectory()) {
            if (!SKIPPED_DIRECTORIES.has(entry.name)) await walk(child);
          } else if (entry.isFile()) {
            found.push(child);
          }
        }
      };
      await walk(start);
      return found.sort();
    },
  };
}

export function memoryFiles(entries: Record<string, string>): RepoFiles {
  const normalised = new Map(Object.entries(entries).map(([path, text]) => [normalise(path), text]));
  return {
    async read(path) {
      return normalised.get(normalise(path)) ?? null;
    },
    async exists(path) {
      return normalised.has(normalise(path));
    },
    async list(dir = '') {
      const prefix = dir ? `${normalise(dir).replace(/\/$/, '')}/` : '';
      return [...normalised.keys()].filter((path) => path.startsWith(prefix)).sort();
    },
  };
}

function normalise(path: string): string {
  return path.replace(/\\/g, '/').replace(/^\.\//, '');
}
