/**
 * The journal chain: what tamper evidence actually catches.
 *
 * The claim is narrow and worth testing precisely. Editing an entry, removing
 * one, reordering them, or replacing a document after the fact is detected;
 * writing a whole journal from scratch, or producing a document by hand, is not.
 * The last two cases here hold the second half of that, so nobody reads the chain
 * as more than it is.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { digest } from '../../src/contract/canonical.js';
import { appendJournal, entryHash, readJournal, verifyJournal } from '../../src/loop/journal.js';

let work: string;
let journal: string;

/** A document on disk and the digest a journal entry records for it. */
function document(name: string, marker: string) {
  const content = { marker, schema: 'arniko.findings/2', findings: [] };
  fs.writeFileSync(path.join(work, name), JSON.stringify(content));
  return { path: name, digest: digest(content), scanId: `scan-${name}`, completedAt: '2026-11-01T00:00:00.000Z' };
}

beforeEach(() => {
  work = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-journal-'));
  journal = path.join(work, 'loop.jsonl');
});

afterEach(() => {
  fs.rmSync(work, { recursive: true, force: true });
});

describe('the chain', () => {
  it('numbers entries, links each to the one before, and verifies', () => {
    const first = appendJournal(journal, {
      repository: '/repo',
      commit: 'aaa1111',
      document: document('a.json', 'a'),
      at: '2026-11-01T00:00:00.000Z',
    });
    expect(first.entry.seq).toBe(1);
    expect(first.entry.previous).toBeNull();

    const second = appendJournal(journal, {
      repository: '/repo',
      commit: 'bbb2222',
      document: document('b.json', 'b'),
      at: '2026-11-02T00:00:00.000Z',
    });
    expect(second.entry.seq).toBe(2);
    expect(second.entry.previous).toBe(first.entry.hash);

    const verification = verifyJournal(journal);
    expect(verification.problems).toEqual([]);
    expect(verification.ok).toBe(true);
    expect(readJournal(journal)).toHaveLength(2);
  });

  it('treats a journal that was never written as empty rather than broken', () => {
    expect(readJournal(journal)).toEqual([]);
    expect(verifyJournal(journal).ok).toBe(true);
    expect(verifyJournal(journal).exists).toBe(false);
    expect(appendJournal(journal, {
      repository: null,
      commit: null,
      document: document('a.json', 'a'),
    }).entry.seq).toBe(1);
  });
});

describe('what it catches', () => {
  function withTwoEntries(): void {
    appendJournal(journal, { repository: null, commit: 'a', document: document('a.json', 'a') });
    appendJournal(journal, { repository: null, commit: 'b', document: document('b.json', 'b') });
  }

  it('says a document is gone rather than counting it as verified', () => {
    withTwoEntries();
    const before = verifyJournal(journal);
    expect(before.missing).toEqual([]);
    expect(before.checked).toHaveLength(2);

    fs.rmSync(path.join(work, 'b.json'));
    const after = verifyJournal(journal);
    // The chain itself still holds; what changed is that one document can no
    // longer be re-digested, and it is named instead of quietly dropped.
    expect(after.ok).toBe(true);
    expect(after.checked).toEqual(['a.json']);
    expect(after.missing).toEqual(['b.json']);
  });

  it('an edit to one field of one entry', () => {
    withTwoEntries();
    const lines = fs.readFileSync(journal, 'utf8').trim().split('\n');
    const entry = JSON.parse(lines[0] as string);
    entry.commit = 'edited';
    lines[0] = JSON.stringify(entry);
    fs.writeFileSync(journal, `${lines.join('\n')}\n`);

    const verification = verifyJournal(journal);
    expect(verification.ok).toBe(false);
    expect(verification.problems[0]).toContain('does not hash to what it holds');
  });

  it('a removed entry, because the next one no longer links', () => {
    withTwoEntries();
    const lines = fs.readFileSync(journal, 'utf8').trim().split('\n');
    fs.writeFileSync(journal, `${lines[1]}\n`);

    const verification = verifyJournal(journal);
    expect(verification.ok).toBe(false);
    expect(verification.problems.join(' ')).toContain('is numbered 2');
  });

  it('a document replaced after it was recorded', () => {
    withTwoEntries();
    const renamed = document('b.json', 'replaced');
    const verification = verifyJournal(journal, new Map([[renamed.path, renamed.digest]]));
    expect(verification.ok).toBe(false);
    expect(verification.problems.join(' ')).toContain('no longer has');
  });

  it('refuses to append to a journal that does not verify', () => {
    withTwoEntries();
    fs.writeFileSync(journal, '{"seq":1,"nonsense":true}\n');
    expect(() =>
      appendJournal(journal, { repository: null, commit: null, document: document('c.json', 'c') }),
    ).toThrow(/does not verify/);
  });

  it('does not catch a document that was written with the digest it claims', () => {
    // The limit, stated so nobody reads the chain as more than it is: a journal
    // written from scratch verifies, and only a re-run can say a scan produced it.
    const body = {
      seq: 1,
      at: '2026-11-01T00:00:00.000Z',
      repository: null,
      commit: 'a',
      document: document('a.json', 'a'),
      previous: null,
    };
    fs.writeFileSync(journal, `${JSON.stringify({ ...body, hash: entryHash(body) })}\n`);
    expect(verifyJournal(journal).ok).toBe(true);
  });
});
