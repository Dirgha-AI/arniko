/**
 * Reading `non-coverage.json`: what this benchmark explicitly does not prove.
 *
 * It is data rather than prose in the renderer so the JSON scorecard and the
 * Markdown page carry the same list, and a test can require it to be non-empty.
 * A benchmark that cannot say what it does not cover is a benchmark whose
 * green rows get quoted for more than they measured.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { NonCoverageItem } from './types.js';

export const NON_COVERAGE_FILE = 'non-coverage.json';

export function loadNonCoverage(root: string): NonCoverageItem[] {
  const file = join(root, NON_COVERAGE_FILE);
  const raw = JSON.parse(readFileSync(file, 'utf8')) as { schema?: unknown; items?: unknown };
  if (raw.schema !== 'arniko.parity-non-coverage/1') {
    throw new Error(`${NON_COVERAGE_FILE}: schema must be 'arniko.parity-non-coverage/1'`);
  }
  if (!Array.isArray(raw.items) || raw.items.length === 0) {
    throw new Error(`${NON_COVERAGE_FILE}: items must be a non-empty array`);
  }
  return raw.items.map((entry: unknown, index: number) => {
    const item = entry as { id?: unknown; statement?: unknown; why?: unknown };
    if (typeof item.id !== 'string' || item.id === '') throw new Error(`${NON_COVERAGE_FILE}: items[${index}].id must be a non-empty string`);
    if (typeof item.statement !== 'string' || item.statement === '') {
      throw new Error(`${NON_COVERAGE_FILE}: items[${index}].statement must be a non-empty string`);
    }
    if (typeof item.why !== 'string' || item.why === '') throw new Error(`${NON_COVERAGE_FILE}: items[${index}].why must be a non-empty string`);
    return { id: item.id, statement: item.statement, why: item.why };
  });
}
