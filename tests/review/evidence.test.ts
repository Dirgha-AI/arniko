/**
 * Quote verification: the four ways a citation can be wrong, and the one way it
 * is right.
 *
 * The parser is real tree-sitter, not a mock. The mid-token case uses a Python
 * triple-quoted string on purpose: the quoted line is present, and the grammar
 * says the quote begins inside a token, which is exactly the fragment a reviewer
 * must not be allowed to call evidence.
 */

import { describe, expect, it } from 'vitest';
import { checkQuote } from '../../src/review/evidence.js';
import { snapshotFromFiles } from '../../src/review/snapshot.js';

const TS = [
  "import { db } from './db';",
  'export function find(userInput: string) {',
  '  return db.query(userInput);',
  '}',
].join('\n');

const files = { 'src/app.ts': TS, 'notes.md': '# notes\nnothing here\n' };

describe('checkQuote', () => {
  it('verifies a verbatim line at the claimed line', async () => {
    const snapshot = snapshotFromFiles(files);
    const quote = await checkQuote(snapshot, { file: 'src/app.ts', line: 3, quote: '  return db.query(userInput);' });
    expect(quote.status).toBe('verified');
    expect(quote.match).toBe('exact');
    expect(quote.locatedAt).toBe(3);
    expect(quote.syntax).toBe('aligned');
    expect(quote.reason).toContain('verbatim');
  });

  it('accepts dropped indentation but records that it did', async () => {
    const snapshot = snapshotFromFiles(files);
    const quote = await checkQuote(snapshot, { file: 'src/app.ts', line: 3, quote: 'return db.query(userInput);' });
    expect(quote.status).toBe('verified');
    expect(quote.match).toBe('indentation');
  });

  it('refutes a quote that is real but at another line, and says where it is', async () => {
    const snapshot = snapshotFromFiles(files);
    const quote = await checkQuote(snapshot, { file: 'src/app.ts', line: 1, quote: '  return db.query(userInput);' });
    expect(quote.status).toBe('refuted');
    expect(quote.locatedAt).toBe(3);
    expect(quote.reason).toContain('src/app.ts:3');
  });

  it('refutes a quote that is not in the file at all', async () => {
    const snapshot = snapshotFromFiles(files);
    const quote = await checkQuote(snapshot, { file: 'src/app.ts', line: 3, quote: '  return db.query(user_input);' });
    expect(quote.status).toBe('refuted');
    expect(quote.locatedAt).toBeNull();
  });

  it('refutes a path outside the snapshot rather than reading the filesystem', async () => {
    const snapshot = snapshotFromFiles(files);
    const quote = await checkQuote(snapshot, { file: '../secret.txt', line: 1, quote: 'token' });
    expect(quote.status).toBe('refuted');
    expect(quote.reason).toContain('outside the snapshot');
  });

  it('refutes a file the snapshot does not hold', async () => {
    const snapshot = snapshotFromFiles(files);
    const quote = await checkQuote(snapshot, { file: 'src/missing.ts', line: 1, quote: 'anything' });
    expect(quote.status).toBe('refuted');
    expect(quote.reason).toContain('holds no file');
  });

  it('reports unknown, not refuted, for a malformed claim', async () => {
    const snapshot = snapshotFromFiles(files);
    const quote = await checkQuote(snapshot, { file: 'src/app.ts', line: 0, quote: '' });
    expect(quote.status).toBe('unknown');
    expect(quote.reason).toContain('malformed');
  });

  it('reports unknown for an empty quote, with the line preserved', async () => {
    const snapshot = snapshotFromFiles(files);
    const quote = await checkQuote(snapshot, { file: 'src/app.ts', line: 3, quote: '' });
    expect(quote.status).toBe('unknown');
    expect(quote.line).toBe(3);
    expect(quote.reason).toContain('empty');
  });

  it('records not_modelled for a file no grammar reads', async () => {
    const snapshot = snapshotFromFiles(files);
    const quote = await checkQuote(snapshot, { file: 'notes.md', line: 2, quote: 'nothing here' });
    expect(quote.status).toBe('verified');
    expect(quote.syntax).toBe('not_modelled');
  });

  it('refuses a line that is present but inside a token', async () => {
    const python = 'x = """\ninside words\n"""\n';
    const snapshot = snapshotFromFiles({ 'src/app.py': python });
    const quote = await checkQuote(snapshot, { file: 'src/app.py', line: 2, quote: 'inside words' });
    expect(quote.status).toBe('unknown');
    expect(quote.syntax).toBe('mid_token');
    expect(quote.reason).toContain('fragment');
  });
});
