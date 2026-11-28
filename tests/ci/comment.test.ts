/**
 * The pull request comment.
 *
 * Two things are asserted here beyond the wording: that the coverage line is
 * present in every comment, including the ones with nothing to report, and that
 * resolved and unverified findings never share a section. The rest of the check —
 * a bare severity, alarm wording, the word "clean" — is enforced by
 * `renderCiComment` itself, which throws rather than returning such a comment, so
 * every case below is also a presentation-contract test.
 */

import { describe, expect, it } from 'vitest';
import { renderCiComment } from '../../src/ci/comment.js';
import { CI_EXIT } from '../../src/ci/types.js';
import { COMPLETED, SECRETS_SKIPPED, SQLI, ciResultFor } from './fixtures.js';

describe('the pull request comment', () => {
  it('leads with what changed', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
    });
    const comment = renderCiComment(result);
    expect(comment.split('\n')[0]).toContain('**Arniko: 1 finding introduced.**');
  });

  it('carries the scanner and file coverage even when nothing changed', async () => {
    const result = await ciResultFor({
      base: { findings: [SQLI], scanners: COMPLETED },
      head: { findings: [SQLI], scanners: COMPLETED },
    });
    const comment = renderCiComment(result);
    expect(comment).toContain('Scanners: 2 of 2 completed at head.');
    expect(comment).toContain('Files at head: 1 of 1 files in the head tree were read by a completed scanner.');
    expect(comment).toContain('Files at base: 1 of 1 files in the base tree were read by a completed scanner.');
    expect(comment).toContain('No finding changed between');
  });

  it('names every scanner that did not finish, with the cause and its own words', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: SECRETS_SKIPPED },
    });
    const comment = renderCiComment(result);
    expect(comment).toContain('betterleaks (skipped, binary missing: "betterleaks: not found on PATH")');
  });

  it('counts the files nothing read, and says why', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, file: 'src/main.zz' }], scanners: COMPLETED },
      paths: ['src/main.zz', 'README.md'],
    });
    const comment = renderCiComment(result);
    expect(comment).toContain('Files at head: 1 of 2 files in the head tree');
    expect(comment).toContain('in kinds no registered scanner is wired for (zz)');
  });

  it('keeps a resolved finding and an unverified one in different sections', async () => {
    const result = await ciResultFor({
      base: {
        findings: [
          { ...SQLI, file: 'src/gone.ts', title: 'Deleted file finding' },
          { ...SQLI, file: 'src/kept.ts', title: 'Unscanned finding', scanner: 'betterleaks' },
        ],
        scanners: COMPLETED,
      },
      head: { findings: [], scanners: SECRETS_SKIPPED },
      paths: ['src/kept.ts'],
    });

    const comment = renderCiComment(result);
    const resolvedSection = comment.slice(comment.indexOf('### Resolved'), comment.indexOf('### Not verified'));
    const notVerifiedSection = comment.slice(comment.indexOf('### Not verified'));

    expect(resolvedSection).toContain('Deleted file finding');
    expect(resolvedSection).not.toContain('Unscanned finding');
    expect(notVerifiedSection).toContain('Unscanned finding');
    expect(comment).toContain('They are not counted as resolved.');
  });

  it('does not call a disappearance resolved when the scanner stopped', async () => {
    const result = await ciResultFor({
      base: { findings: [{ ...SQLI, scanner: 'betterleaks' }], scanners: COMPLETED },
      head: { findings: [], scanners: SECRETS_SKIPPED },
    });
    const comment = renderCiComment(result);
    expect(comment).not.toContain('### Resolved');
    expect(comment).toContain('### Not verified (1)');
    expect(comment).toContain('not verified');
  });

  it('shows a state change with its direction and the head state', async () => {
    const result = await ciResultFor({
      base: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'unreachable' }], scanners: COMPLETED },
    });
    const comment = renderCiComment(result);
    expect(comment).toContain('Exploitable → Unreachable (improved): SQL injection at src/db.ts:12.');
    expect(comment).toContain('Head state Unreachable, critical severity, high confidence.');
  });

  it('lists a state change the head run could not repeat as not comparable', async () => {
    const result = await ciResultFor({
      base: { findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED },
    });
    const comment = renderCiComment(result);
    expect(comment).toContain('### Not comparable (1)');
    expect(comment).toContain('not comparable');
  });

  it('reports a failed gate with the findings that matched and the policy it used', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      failOn: 'exploitable:critical',
    });
    const comment = renderCiComment(result);
    expect(comment).toContain('Gate: failed. 1 finding in the diff matched the fail policy:');
    expect(comment).toContain('Exploitable, critical severity, high confidence: SQL injection at src/db.ts:12.');
    expect(comment).toContain(`Exit code ${CI_EXIT.policyFailed}.`);
  });

  it('reports an inconclusive gate with the verdict it could not reach', async () => {
    const result = await ciResultFor({
      base: { findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED },
    });
    const comment = renderCiComment(result);
    expect(comment).toContain('Gate: inconclusive.');
    expect(comment).toContain(`Exit code ${CI_EXIT.inconclusive}.`);
  });

  it('says the gate was not applied when the policy is none, and names what it did not judge', async () => {
    const result = await ciResultFor({
      base: { findings: [{ ...SQLI, state: 'reachable' }], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'present' }], scanners: COMPLETED },
      failOn: 'none',
    });
    const comment = renderCiComment(result);
    expect(result.gate.exitCode).toBe(0);
    expect(comment).toContain('Gate: not applied. The policy is `none`');
    expect(comment).toContain('- Not judged:');
    expect(comment).toContain('Exit code 0.');
  });

  it('caps a section and points at the summary for the rest', async () => {
    const findings = Array.from({ length: 12 }, (_value, index) => ({
      ...SQLI,
      title: `injection ${index + 1}`,
      line: index + 1,
    }));
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings, scanners: COMPLETED },
      paths: ['src/db.ts'],
    });
    const comment = renderCiComment(result, { maxFindings: 5, summaryPath: 'arniko-ci.json' });
    expect(comment).toContain('### Introduced findings (12)');
    expect(comment).toContain('7 more findings are not listed here; the full set is in arniko-ci.json.');
  });

  it('renders a finding whose own text breaks the tone rules, because that text is echoed', async () => {
    // A scanner's title and remediation are quoted, not authored. A repository
    // with a file called clean.ts, or an adapter that says "Immediately rotate
    // it", has to render.
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: {
        findings: [
          {
            ...SQLI,
            state: 'exploitable',
            file: 'src/clean.ts',
            title: 'Critical vulnerability found!',
            remediation: 'Immediately rotate it, this is urgent',
          },
        ],
        scanners: COMPLETED,
      },
      paths: ['src/clean.ts'],
    });
    const comment = renderCiComment(result);
    expect(comment).toContain('Critical vulnerability found!');
  });

  it('never uses alarm wording, an exclamation or the word clean', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
    });
    const comment = renderCiComment(result);
    expect(comment.toLowerCase()).not.toContain('clean');
    expect(comment).not.toContain('!');
    expect(comment.toLowerCase()).not.toContain('immediately');
  });
});

describe('the evidence the comment rests on', () => {
  it('names both trees and the time the head analysis finished, on the first line', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
    });
    const first = renderCiComment(result).split('\n')[0];

    // ADR-0018: a comment read two pushes later has to say which tree it is about.
    expect(first).toContain('Base `aaaaaaaaaaaa`');
    expect(first).toContain('head `bbbbbbbbbbbb`');
    expect(first).toContain('head analysed 2026-11-24T09:00:05Z');
    expect(first).toContain('**Arniko: 1 finding introduced.**');
  });

  it('names a directory side by its digest, not as a commit', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
    });
    const asDirectory = {
      ...result,
      head: {
        ...result.head,
        kind: 'directory' as const,
        label: '/tmp/v2',
        id: 'tree:0123456789abcdef0123456789abcdef',
      },
    };
    const first = renderCiComment(asDirectory).split('\n')[0];
    expect(first).toContain('head `tree:0123456789…`');
    expect(first).not.toContain('bbbbbbbbbbbb');
  });
});

describe('what a differential report says about itself', () => {
  it('keeps a finding whose base run never read it out of the introduced section', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      env: { scannerAtBase: () => ({ status: 'skipped', reason: 'opengrep: not found on PATH' }) },
    });
    const comment = renderCiComment(result);

    expect(comment.split('\n')[0]).toContain('**Arniko: 1 not proven introduced.**');
    expect(comment).not.toContain('### Introduced findings');
    expect(comment).toContain('### Not proven introduced (1)');
    expect(comment).toContain('They are not counted as introduced.');
    expect(comment).toContain('the scanner opengrep was skipped against the base (opengrep: not found on PATH)');
  });

  it('names every file and scanner the comparison could not cover', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
      notCompared: {
        baseUnread: ['src/legacy.ts'],
        headUnread: ['infra/main.zz'],
        unreadBoth: ['infra/main.zz'],
        removed: 2,
        added: 2,
        scannersOnlyAtBase: [{ id: 'bandit', reason: 'failed, exit nonzero: "boom"' }],
      },
    });
    const comment = renderCiComment(result);
    const block = comment.slice(comment.indexOf('### Not compared'));

    expect(block).toContain('1 file this change touched was read at head and not at base');
    expect(block).toContain('src/legacy.ts');
    expect(block).toContain('read by no scanner on either side');
    expect(block).toContain('infra/main.zz');
    expect(block).toContain(
      'The scanner bandit completed against the base and not at head (failed, exit nonzero: "boom")',
    );
    expect(block).toContain('Renames are not followed: this change removed 2 paths and added 2 paths');
  });

  it('refuses an empty headline when no file was read on both sides', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });
    // Nothing in the documents was read on either side of the comparison.
    const nothing = { ...result, comparable: 0 };
    const comment = renderCiComment(nothing);
    expect(comment.split('\n')[0]).toContain(
      '**The comparison established nothing: no completed scanner read a file this comparison could use on both sides of origin/main → HEAD.**',
    );
    expect(comment).not.toContain('No finding changed');
  });

  it('says nothing was skipped when nothing was, so an empty section cannot be misread', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
    });
    const comment = renderCiComment(result);
    expect(comment).toContain('### Not compared');
    expect(comment).toContain('Nothing: a completed scanner read every one of the 1 file this change touched');
  });

  it('shows only what the change introduced, and says what it withheld', async () => {
    const result = await ciResultFor({
      base: {
        findings: [
          { ...SQLI, file: 'src/keep.ts', title: 'Old injection' },
          { ...SQLI, file: 'src/gone.ts', title: 'Deleted injection' },
        ],
        scanners: COMPLETED,
      },
      head: {
        findings: [
          { ...SQLI, file: 'src/keep.ts', title: 'Old injection' },
          { ...SQLI, file: 'src/db.ts', title: 'New injection', state: 'exploitable' },
        ],
        scanners: COMPLETED,
      },
      paths: ['src/keep.ts', 'src/db.ts'],
      report: 'introduced',
      failOn: 'exploitable:critical',
    });
    const comment = renderCiComment(result);

    expect(comment.split('\n')[0]).toContain('**Arniko: 1 finding introduced.**');
    expect(comment).toContain('### Introduced findings (1)');
    expect(comment).toContain('New injection');
    expect(comment).not.toContain('Old injection');
    expect(comment).not.toContain('### Resolved');
    expect(comment).toContain('Not shown: 1 finding the change did not touch and 1 it resolved.');
  });

  it('states what a comparison of two directories was, and what kind each side is', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [{ ...SQLI, state: 'exploitable' }], scanners: COMPLETED },
    });
    const mixed = {
      ...result,
      base: { ...result.base, kind: 'directory' as const, label: '/tmp/v0.3.0' },
    };
    const comment = renderCiComment(mixed);
    expect(comment).toContain('`/tmp/v0.3.0` is a directory and `HEAD` is a commit');
  });

  it('says the two sides hold the same tree instead of claiming a comparison', async () => {
    const result = await ciResultFor({
      base: { findings: [], scanners: COMPLETED },
      head: { findings: [], scanners: COMPLETED },
    });
    const sameCommit = { ...result, head: { ...result.head, id: result.base.id } };
    expect(renderCiComment(sameCommit)).toContain(`Base and head are the same commit (${'a'.repeat(12)})`);

    const sameTree = {
      ...result,
      base: { ...result.base, kind: 'directory' as const, label: '/tmp/one', id: 'tree:abc' },
      head: { ...result.head, kind: 'directory' as const, label: '/tmp/two', id: 'tree:abc' },
    };
    expect(renderCiComment(sameTree)).toContain('Base and head hold the same content');
  });
});
