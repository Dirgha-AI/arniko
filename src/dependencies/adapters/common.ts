/**
 * Shared pieces for the four lockfile adapters.
 *
 * The TOML reader below is a deliberate subset: it understands table headers,
 * key/value pairs with quoted strings, booleans and single-line arrays, which is
 * everything `poetry.lock` and `Cargo.lock` use for the fields a matcher reads.
 * It is not a general TOML parser and does not pretend to be one — a value it
 * cannot read is left out, and an entry that then has no name or version is
 * reported as unresolved rather than guessed at.
 */

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

/** One `[table]` or `[[array-of-tables]]` entry with its scalar values. */
export interface TomlTable {
  header: string;
  values: Record<string, string | boolean | string[]>;
}

/** Strips a `#` comment that is not inside a quoted string. */
function stripComment(line: string): string {
  let inString = false;
  let quote = '';
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index];
    if (inString) {
      if (character === '\\') index += 1;
      else if (character === quote) inString = false;
      continue;
    }
    if (character === '"' || character === "'") {
      inString = true;
      quote = character;
      continue;
    }
    if (character === '#') return line.slice(0, index);
  }
  return line;
}

function parseValue(raw: string): string | boolean | string[] | null {
  const value = raw.trim();
  if (value === '') return null;
  if (value === 'true') return true;
  if (value === 'false') return false;
  if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
    return value.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  if (value.startsWith("'") && value.endsWith("'") && value.length >= 2) return value.slice(1, -1);
  if (value.startsWith('[') && value.endsWith(']')) {
    const inner = value.slice(1, -1);
    const parts: string[] = [];
    const pattern = /"((?:[^"\\]|\\.)*)"/g;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(inner)) !== null) parts.push(match[1] as string);
    return parts;
  }
  return null;
}

/**
 * Reads the array-of-tables entries of a TOML document.
 *
 * Multi-line strings are skipped rather than mis-parsed: a `"""` opens a value
 * this reader does not model, so everything up to the closing `"""` is discarded.
 */
export function scanTomlTables(text: string, headers: readonly string[]): TomlTable[] {
  const tables: TomlTable[] = [];
  let current: TomlTable | null = null;
  let inMultiline: string | null = null;
  let pendingArrayKey: string | null = null;
  let pendingArray: string[] = [];

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();

    if (inMultiline) {
      if (line.includes(inMultiline)) inMultiline = null;
      continue;
    }
    if (line === '') continue;
    if (line.includes('"""')) {
      const occurrences = line.split('"""').length - 1;
      if (occurrences % 2 === 1) inMultiline = '"""';
      continue;
    }
    if (line.includes("'''")) {
      const occurrences = line.split("'''").length - 1;
      if (occurrences % 2 === 1) inMultiline = "'''";
      continue;
    }

    const arrayHeader = /^\[\[(.+)\]\]$/.exec(line);
    if (arrayHeader?.[1]) {
      const header = arrayHeader[1].trim();
      current = headers.includes(header) ? { header, values: {} } : null;
      if (current) tables.push(current);
      continue;
    }
    if (/^\[(.+)\]$/.test(line)) {
      current = null;
      continue;
    }

    // A multi-line array continues until the closing bracket.
    if (pendingArrayKey !== null && current) {
      const pattern = /"((?:[^"\\]|\\.)*)"/g;
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(stripComment(line))) !== null) pendingArray.push(match[1] as string);
      if (line.includes(']')) {
        current.values[pendingArrayKey] = pendingArray;
        pendingArrayKey = null;
        pendingArray = [];
      }
      continue;
    }

    const pair = /^([A-Za-z0-9_-]+)\s*=\s*(.*)$/.exec(stripComment(line));
    if (!pair?.[1] || !current) continue;
    const rawValue = (pair[2] ?? '').trim();
    if (rawValue.startsWith('[') && !rawValue.includes(']')) {
      pendingArrayKey = pair[1];
      pendingArray = [];
      continue;
    }
    const value = parseValue(rawValue);
    if (value !== null) current.values[pair[1]] = value;
  }

  return tables;
}

export function asString(value: string | boolean | string[] | undefined): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}

/** Reads a file, or returns null when it is absent. */
export async function readOptional(path: string): Promise<string | null> {
  try {
    return await readFile(path, 'utf8');
  } catch {
    return null;
  }
}

export function relativeTo(root: string, file: string): string {
  const prefix = root.endsWith('/') ? root : `${root}/`;
  return file.startsWith(prefix) ? file.slice(prefix.length) : file;
}

export function joinPath(root: string, name: string): string {
  return join(root, name);
}

/**
 * A version that cannot come from a registry, and therefore cannot have an
 * advisory: a local path, a link, a git URL, an archive.
 */
export function nonRegistryReason(specifier: string): string | null {
  const value = specifier.trim();
  if (value === '') return null;
  if (/^(file|link|workspace|path|portal):/i.test(value)) return value;
  if (/^(git|git\+ssh|git\+https?|https?):/i.test(value)) return value;
  if (/^\.{0,2}\//.test(value) || /^[a-zA-Z]:[\\/]/.test(value)) return value;
  if (/^\d+\.\d+\.\d+/.test(value) || value.startsWith('v')) return null;
  if (/^[\^~><=]/.test(value) || value === '*' || value === 'latest' || value.includes('||')) return null;
  return null;
}
