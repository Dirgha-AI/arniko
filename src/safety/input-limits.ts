/**
 * Deterministic limits for hostile inputs.
 *
 * A scanner that parses a repository is parsing data an attacker may have
 * written. These limits are intentionally blunt: a file, document, archive path
 * or JSON tree that exceeds them is refused with a reason, never truncated and
 * then treated as a complete read.
 */
import { readFileSync, statSync } from 'node:fs';
import { parseDocument } from 'yaml';

export const MAX_INPUT_BYTES = 8 * 1024 * 1024;
export const MAX_JSON_DEPTH = 128;
export const MAX_YAML_ALIASES = 100;
export const MAX_ARCHIVE_DEPTH = 1;

export class InputLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InputLimitError';
  }
}

export function assertInputSize(text: string, label: string, maxBytes = MAX_INPUT_BYTES): void {
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > maxBytes) {
    throw new InputLimitError(`${label} is ${bytes} bytes, past the ${maxBytes}-byte input limit`);
  }
}

export function assertFileSize(path: string, label = path, maxBytes = MAX_INPUT_BYTES): void {
  const size = statSync(path).size;
  if (size > maxBytes) {
    throw new InputLimitError(`${label} is ${size} bytes, past the ${maxBytes}-byte input limit`);
  }
}

export function readFileLimited(
  path: string,
  label = path,
  maxBytes = MAX_INPUT_BYTES,
): string {
  assertFileSize(path, label, maxBytes);
  const text = readFileSync(path, 'utf8');
  assertInputSize(text, label, maxBytes);
  return text;
}

/** Reject a path before an archive extractor writes it. */
export function assertSafeArchiveEntry(name: string): void {
  if (!name || name.includes('\0')) {
    throw new InputLimitError('archive entry has an empty or NUL name');
  }
  if (name.startsWith('/') || name.startsWith('\\') || /^[A-Za-z]:/.test(name)) {
    throw new InputLimitError(`archive entry is absolute: ${name}`);
  }
  const parts = name.split(/[\\/]+/);
  if (parts.some((part) => part === '..')) {
    throw new InputLimitError(`archive entry escapes its root: ${name}`);
  }
}

export function assertArchiveDepth(depth: number, maxDepth = MAX_ARCHIVE_DEPTH): void {
  if (!Number.isInteger(depth) || depth < 0) {
    throw new InputLimitError(`archive depth is not a non-negative integer: ${depth}`);
  }
  if (depth > maxDepth) {
    throw new InputLimitError(`archive nesting depth ${depth} exceeds the ${maxDepth} level limit`);
  }
}

export function measureDepth(value: unknown): number {
  if (Array.isArray(value)) {
    return 1 + value.reduce((max, item) => Math.max(max, measureDepth(item)), 0);
  }
  if (value !== null && typeof value === 'object') {
    return 1 + Object.values(value).reduce((max, item) => Math.max(max, measureDepth(item)), 0);
  }
  return 0;
}

export function assertJsonDepth(value: unknown, label: string, maxDepth = MAX_JSON_DEPTH): void {
  const depth = measureDepth(value);
  if (depth > maxDepth) {
    throw new InputLimitError(`${label} has JSON depth ${depth}, past the ${maxDepth}-level limit`);
  }
}

export function parseJsonLimited(
  text: string,
  label: string,
  options: { maxBytes?: number; maxDepth?: number } = {},
): unknown {
  assertInputSize(text, label, options.maxBytes ?? MAX_INPUT_BYTES);
  const value = JSON.parse(text) as unknown;
  assertJsonDepth(value, label, options.maxDepth ?? MAX_JSON_DEPTH);
  return value;
}

export function parseYamlLimited(
  text: string,
  label: string,
  options: { maxBytes?: number; maxAliasCount?: number; maxDepth?: number } = {},
): unknown {
  assertInputSize(text, label, options.maxBytes ?? MAX_INPUT_BYTES);
  const document = parseDocument(text);
  if (document.errors.length > 0) {
    throw new InputLimitError(`${label} is not valid YAML: ${document.errors[0]?.message ?? 'unknown error'}`);
  }
  const value = document.toJS({ maxAliasCount: options.maxAliasCount ?? MAX_YAML_ALIASES });
  assertJsonDepth(value, label, options.maxDepth ?? MAX_JSON_DEPTH);
  return value;
}
