/**
 * The cited regulatory mapping table is held to the clause tables the annex
 * emits. A clause identifier in the document that no instrument or code table
 * carries is an invented citation; a clause the annex emits that the document
 * omits is a gap in the cited table.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { ANNEX_CLAUSES } from '../../src/compliance/annex/clauses.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const DOC = readFileSync(join(REPO, 'docs/regulatory-mapping.md'), 'utf8');

function tableIds(prefix: string): string[] {
  const ids: string[] = [];
  for (const line of DOC.split('\n')) {
    const match = /^\| ([^|]+?) \|/.exec(line);
    if (!match) continue;
    const id = (match[1] ?? '').trim();
    if (id.startsWith(prefix)) ids.push(id);
  }
  return ids.sort();
}

describe('the cited regulatory mapping table', () => {
  it('lists every CRA clause the annex emits, with the same identifiers', () => {
    const expected = ANNEX_CLAUSES.cra.map((entry) => entry.id.replace(/^CRA /, '')).sort();
    const documented = [...tableIds('Art. '), ...tableIds('Annex I ')].sort();
    expect(documented).toEqual(expected);
  });

  it('lists every IEC 62443 clause the annex emits, with the same identifiers', () => {
    const expected = ANNEX_CLAUSES.iec62443.map((entry) => entry.id).sort();
    expect(tableIds('62443-')).toEqual(expected);
  });

  it('cites only the three instrument sources', () => {
    const urls = [...DOC.matchAll(/https:\/\/[^)\s]+/g)].map((match) => match[0]);
    expect(new Set(urls)).toEqual(
      new Set([
        'https://eur-lex.europa.eu/eli/reg/2024/2847/oj',
        'https://webstore.iec.ch/en/publication/34421',
        'https://webstore.iec.ch/en/publication/33615',
      ]),
    );
  });

  it('states that the mapping is not a certification', () => {
    expect(DOC).toContain('not a certification');
  });
});
