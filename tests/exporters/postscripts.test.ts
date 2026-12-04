/**
 * Post-scripts: declarative verification notes, never code.
 *
 * The assertions are about the two claims the feature must not break: a
 * post-script cannot invent a finding, and no text in the document is ever
 * executed. The bundle assertions add the third: report and PoC text is stored
 * as labelled plain text, hashed by the manifest, and a failed step makes the
 * export partial.
 */

import { createHash } from 'node:crypto';
import { access, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildContractDocument, type ContractFindingInput } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import {
  BUNDLE_ENTRIES,
  POSTSCRIPT_ENTRY,
  buildExportBundle,
  partialReasonsFor,
} from '../../src/exporters/bundle.js';
import { checkExportBundle } from '../../src/exporters/bundleCheck.js';
import { ExportUsageError, parseExportArgs, runExport, type ExportIo } from '../../src/exporters/cli.js';
import {
  ATTACKER_INFLUENCED,
  POSTSCRIPT_STEP_KINDS,
  POSTSCRIPT_VERSION,
  PostScriptValidationError,
  applyPostScripts,
  parsePostScriptDocument,
  type PostScriptDocument,
} from '../../src/exporters/postScripts.js';
import { zipBuffer } from '../../src/exporters/zipWrite.js';
import { iterateZip } from '../../src/dependencies/database/zip.js';
import type { ScannerReport } from '../../src/types/index.js';

const completed = (tool: string): ScannerReport => ({ tool, status: 'completed', durationMs: 5, findings: 1 });

const FINDINGS: ContractFindingInput[] = [
  {
    tool: 'opengrep',
    severity: 'high',
    title: 'SQL injection',
    description: 'User input reaches a query',
    message: 'SQL injection: User input reaches a query',
    file: 'src/db.ts',
    line: 12,
    ruleId: 'sql-injection',
    cwe: 'CWE-89',
    evidence: 'db.query(`SELECT ${id}`)',
  },
  {
    tool: 'arniko-secrets',
    severity: 'critical',
    title: 'AWS access key',
    description: 'A key is committed',
    message: 'AWS access key: A key is committed',
    file: 'app/billing.env',
    line: 3,
    category: 'secrets',
    evidence: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
  },
  {
    tool: 'bandit',
    severity: 'medium',
    title: 'Path traversal',
    description: 'A path is joined from input',
    message: 'Path traversal: A path is joined from input',
    file: 'src/files.ts',
    line: 20,
    ruleId: 'path-traversal',
    cwe: 'CWE-22',
  },
];

function document(): ContractDocument {
  return buildContractDocument({
    scanId: 'scan-postscripts-1',
    status: 'completed',
    target: '/home/salik/private/repo',
    targetKind: 'path',
    findings: FINDINGS,
    scanners: [completed('opengrep'), completed('arniko-secrets'), completed('bandit')],
    startedAt: new Date('2026-12-05T10:00:00.000Z'),
    completedAt: new Date('2026-12-05T10:00:02.000Z'),
    engineVersion: '0.3.0',
    analysis: null,
  });
}

function ids(source = document()): string[] {
  return buildExportBundle(source).findings.findings.map((finding) => finding.id);
}

function postScriptDocument(steps: unknown[]): PostScriptDocument {
  return parsePostScriptDocument({ schema: POSTSCRIPT_VERSION, steps });
}

function markStep(id: string, finding: string, verdict: string, evidence = 'reran the check') {
  return { kind: 'mark', id, finding, verdict, evidence };
}

async function readEntries(bytes: Buffer): Promise<Map<string, string>> {
  const root = await mkdtemp(join(tmpdir(), 'arniko-postscripts-'));
  try {
    const path = join(root, 'bundle.zip');
    await writeFile(path, bytes);
    const entries = new Map<string, string>();
    for await (const entry of iterateZip(path)) entries.set(entry.name, entry.data.toString('utf8'));
    return entries;
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

async function tempDir(): Promise<string> {
  return mkdtemp(join(tmpdir(), 'arniko-postscripts-cli-'));
}

const roots: string[] = [];
async function tempRoot(): Promise<string> {
  const root = await tempDir();
  roots.push(root);
  return root;
}

afterEach(async () => {
  while (roots.length > 0) {
    const root = roots.pop();
    if (root) await rm(root, { recursive: true, force: true });
  }
});

function captureIo(): ExportIo & { outLines: string[]; errLines: string[] } {
  const outLines: string[] = [];
  const errLines: string[] = [];
  return { outLines, errLines, out: (line) => outLines.push(line), err: (line) => errLines.push(line) };
}

describe('the post-script allowlist', () => {
  it('names exactly three step kinds', () => {
    expect(POSTSCRIPT_STEP_KINDS).toEqual(['mark', 'report', 'poc']);
  });

  it('refuses a shell step by name', () => {
    expect(() =>
      postScriptDocument([{ kind: 'shell', id: 'run-it', finding: 'cfnd_x', command: 'curl http://example.test' }]),
    ).toThrow(/not an allowed step kind/);
  });

  it('refuses a command field on an allowed step', () => {
    expect(() =>
      postScriptDocument([
        {
          kind: 'report',
          id: 'summary',
          finding: 'cfnd_x',
          title: 'Report',
          text: 'text',
          command: 'sh ./report.sh',
        },
      ]),
    ).toThrow(/command/i);
  });

  it('refuses a package install field', () => {
    expect(() =>
      postScriptDocument([
        { kind: 'poc', id: 'exploit', finding: 'cfnd_x', title: 'PoC', text: 'text', install: 'npm i evil' },
      ]),
    ).toThrow(/install/i);
  });

  it('refuses an unknown step kind and an unknown top-level field', () => {
    expect(() => postScriptDocument([{ kind: 'exec', id: 'x', finding: 'cfnd_x', text: 'x' }])).toThrow(
      PostScriptValidationError,
    );
    expect(() =>
      parsePostScriptDocument({ schema: POSTSCRIPT_VERSION, steps: [], shell: 'curl example.test' }),
    ).toThrow(/shell/i);
  });

  it('refuses a step id that could become a path', () => {
    expect(() => postScriptDocument([markStep('../escape', 'cfnd_x', 'verified')])).toThrow(
      PostScriptValidationError,
    );
    expect(() => postScriptDocument([markStep('Reports/x', 'cfnd_x', 'verified')])).toThrow(
      PostScriptValidationError,
    );
  });

  it('refuses a second verdict for one finding', () => {
    const [first] = ids();
    expect(() =>
      postScriptDocument([markStep('one', first as string, 'verified'), markStep('two', first as string, 'refuted')]),
    ).toThrow(/already has a post-script verdict/);
  });

  it('refuses a mark with no evidence and a report with no text', () => {
    expect(() => postScriptDocument([{ kind: 'mark', id: 'm', finding: 'cfnd_x', verdict: 'verified', evidence: '' }])).toThrow(
      PostScriptValidationError,
    );
    expect(() =>
      postScriptDocument([{ kind: 'report', id: 'r', finding: 'cfnd_x', title: 'Report', text: '' }]),
    ).toThrow(PostScriptValidationError);
  });
});

describe('applying post-scripts', () => {
  it('records verified, refuted and inconclusive with their evidence', () => {
    const [sql, secret, path] = ids();
    const applied = applyPostScripts(
      postScriptDocument([
        markStep('sql-check', sql as string, 'verified', 'the generated test failed as expected'),
        markStep('secret-check', secret as string, 'refuted', 'the key is a documented test fixture'),
        markStep('path-check', path as string, 'inconclusive', 'the sandbox could not reach the route'),
      ]),
      buildExportBundle(document()).findings,
    );
    expect(applied.record.steps.map((step) => [step.id, step.status, step.verdict])).toEqual([
      ['sql-check', 'completed', 'verified'],
      ['secret-check', 'completed', 'refuted'],
      ['path-check', 'completed', 'inconclusive'],
    ]);
    expect(applied.record.basis).toBe('declared-in-post-script');
    expect(applied.record.steps.map((step) => step.evidence)).toEqual([
      'the generated test failed as expected',
      'the key is a documented test fixture',
      'the sandbox could not reach the route',
    ]);
    expect(applied.counts).toMatchObject({ steps: 3, completed: 3, failed: 0, verified: 1, refuted: 1, inconclusive: 1 });
  });

  it('cannot invent a finding: an unknown target fails the step', () => {
    const applied = applyPostScripts(
      postScriptDocument([markStep('invented', 'cfnd_0000000000000000', 'verified')]),
      buildExportBundle(document()).findings,
    );
    expect(applied.record.steps[0]).toMatchObject({
      status: 'failed',
      reason: 'finding_not_in_bundle',
      verdict: 'verified',
    });
    expect(applied.counts).toMatchObject({ completed: 0, failed: 1 });
  });

  it('stores a report and a PoC as labelled plain text', () => {
    const [sql] = ids();
    const applied = applyPostScripts(
      postScriptDocument([
        { kind: 'report', id: 'sql-report', finding: sql as string, title: 'SQL report', text: 'The query is unsafe.' },
        { kind: 'poc', id: 'sql-poc', finding: sql as string, title: 'SQL PoC', text: "id' OR 1=1 --" },
      ]),
      buildExportBundle(document()).findings,
    );
    expect(applied.entries.map((entry) => entry.name)).toEqual(['reports/sql-report.txt', 'pocs/sql-poc.txt']);
    expect(applied.entries[0]?.text).toContain('content-policy: attacker-influenced');
    expect(applied.entries[0]?.text).toContain('executed: no');
    expect(applied.entries[0]?.text).toContain('The query is unsafe.');
    expect(applied.entries[1]?.text).toContain("id' OR 1=1 --");
  });

  it('never executes the text it copies', async () => {
    const root = await tempRoot();
    const sentinel = join(root, 'executed.txt');
    const [sql] = ids();
    const text = `require('node:fs').writeFileSync(${JSON.stringify(sentinel)}, 'executed')`;
    const applied = applyPostScripts(
      postScriptDocument([{ kind: 'poc', id: 'inert', finding: sql as string, title: 'Inert', text }]),
      buildExportBundle(document()).findings,
    );
    expect(applied.entries[0]?.text).toContain(text);
    await expect(access(sentinel)).rejects.toThrow();
  });

  it('imports no execution primitive', () => {
    const source = readFileSync(new URL('../../src/exporters/postScripts.ts', import.meta.url), 'utf8');
    expect(source).not.toMatch(/node:child_process|node:vm|\bexecFile\b|\bspawn\b|\beval\(|new Function/);
  });
});

describe('the bundle with post-scripts', () => {
  it('includes reports and pocs as hashed plain text and stays complete', async () => {
    const [sql] = ids();
    const appliedDoc = postScriptDocument([
      markStep('sql-check', sql as string, 'verified', 'the test failed as expected'),
      { kind: 'report', id: 'sql-report', finding: sql as string, title: 'SQL report', text: 'The query is unsafe.' },
      { kind: 'poc', id: 'sql-poc', finding: sql as string, title: 'SQL PoC', text: "id' OR 1=1 --" },
    ]);
    const bundle = buildExportBundle(document(), appliedDoc);
    const entries = await readEntries(bundle.bytes);

    expect(bundle.manifest.completeness).toBe('complete');
    expect(bundle.manifest.partialReasons).toEqual([]);
    expect([...entries.keys()].sort()).toEqual(
      [...BUNDLE_ENTRIES, POSTSCRIPT_ENTRY, 'reports/sql-report.txt', 'pocs/sql-poc.txt'].sort(),
    );
    expect(bundle.manifest.postScripts).toMatchObject({ steps: 3, completed: 3, reports: 1, pocs: 1, verified: 1 });
    expect(bundle.summary.postScripts).toEqual(bundle.manifest.postScripts);

    for (const name of [POSTSCRIPT_ENTRY, 'reports/sql-report.txt', 'pocs/sql-poc.txt']) {
      const declared = bundle.manifest.entries.find((entry) => entry.name === name);
      const body = entries.get(name) as string;
      expect(declared).toBeDefined();
      expect(declared?.bytes).toBe(Buffer.byteLength(body, 'utf8'));
      expect(declared?.sha256).toBe(`sha256:${createHash('sha256').update(body, 'utf8').digest('hex')}`);
      expect(declared?.contentPolicy).toBe(ATTACKER_INFLUENCED);
    }
    expect(bundle.manifest.entries.find((entry) => entry.name === 'reports/sql-report.txt')?.mediaType).toBe(
      'text/plain',
    );
    expect(entries.get('reports/sql-report.txt')).toContain('The query is unsafe.');
    expect(entries.get(POSTSCRIPT_ENTRY)).toContain('the test failed as expected');
  });

  it('marks a failed post-script partial and never complete', () => {
    const reason = postScriptDocument([markStep('invented', 'cfnd_0000000000000000', 'verified')]);
    const bundle = buildExportBundle(document(), reason);
    expect(bundle.manifest.completeness).toBe('partial');
    expect(bundle.manifest.partialReasons).toEqual(['postscript_failed:invented']);
    expect(partialReasonsFor(document(), bundle.postScripts)).toEqual(['postscript_failed:invented']);
  });

  it('is byte-identical when built twice from the same post-scripts', () => {
    const [sql] = ids();
    const appliedDoc = postScriptDocument([
      { kind: 'report', id: 'r', finding: sql as string, title: 'R', text: 'body' },
    ]);
    expect(buildExportBundle(document(), appliedDoc).bytes.equals(buildExportBundle(document(), appliedDoc).bytes)).toBe(
      true,
    );
  });
});

describe('checking a bundle with post-scripts', () => {
  it('passes when the archive matches the document and the post-scripts', async () => {
    const root = await tempRoot();
    const path = join(root, 'bundle.zip');
    const [sql] = ids();
    const ps = postScriptDocument([
      markStep('sql-check', sql as string, 'verified', 'the test failed as expected'),
      { kind: 'report', id: 'sql-report', finding: sql as string, title: 'SQL report', text: 'The query is unsafe.' },
    ]);
    const bundle = buildExportBundle(document(), ps);
    await writeFile(path, bundle.bytes);
    const checked = await checkExportBundle(path, document(), ps);
    expect(checked.problems).toEqual([]);
    expect(checked.ok).toBe(true);
    expect(checked.postScripts?.counts.completed).toBe(2);
  });

  it('rejects a report whose bytes no longer match the manifest', async () => {
    const root = await tempRoot();
    const path = join(root, 'bundle.zip');
    const [sql] = ids();
    const ps = postScriptDocument([
      { kind: 'report', id: 'sql-report', finding: sql as string, title: 'SQL report', text: 'The query is unsafe.' },
    ]);
    const bundle = buildExportBundle(document(), ps);
    const entries = await readEntries(bundle.bytes);
    const tampered = [...entries.entries()].map(([name, body]) => ({
      name,
      data: Buffer.from(name === 'reports/sql-report.txt' ? 'replaced body' : body, 'utf8'),
    }));
    await writeFile(path, zipBuffer(tampered));
    const checked = await checkExportBundle(path, document(), ps);
    expect(checked.ok).toBe(false);
    expect(checked.problems.map((problem) => problem.code)).toContain('digest_mismatch');
    expect(checked.problems.map((problem) => problem.code)).toContain('postscript_entry_mismatch');
  });

  it('rejects a record whose counts do not match its steps', async () => {
    const root = await tempRoot();
    const path = join(root, 'bundle.zip');
    const [sql] = ids();
    const ps = postScriptDocument([markStep('sql-check', sql as string, 'verified')]);
    const bundle = buildExportBundle(document(), ps);
    const entries = await readEntries(bundle.bytes);
    const record = JSON.parse(entries.get(POSTSCRIPT_ENTRY) as string) as {
      basis: string;
      counts: { completed: number };
    };
    record.counts.completed = 99;
    record.basis = 'executed';
    const tampered = [...entries.entries()].map(([name, body]) => ({
      name,
      data: Buffer.from(name === POSTSCRIPT_ENTRY ? JSON.stringify(record) : body, 'utf8'),
    }));
    await writeFile(path, zipBuffer(tampered));
    const checked = await checkExportBundle(path, document(), ps);
    expect(checked.ok).toBe(false);
    expect(checked.problems.map((problem) => problem.code)).toContain('postscript_count_mismatch');
    expect(checked.problems.map((problem) => problem.code)).toContain('postscript_misattributed');
  });

  it('still checks an archive without the source post-script document', async () => {
    const root = await tempRoot();
    const path = join(root, 'bundle.zip');
    const [sql] = ids();
    const ps = postScriptDocument([
      markStep('sql-check', sql as string, 'verified'),
      { kind: 'poc', id: 'sql-poc', finding: sql as string, title: 'PoC', text: 'payload' },
    ]);
    await writeFile(path, buildExportBundle(document(), ps).bytes);
    const checked = await checkExportBundle(path, document());
    expect(checked.problems).toEqual([]);
    expect(checked.ok).toBe(true);
  });
});

describe('arniko export --postscripts', () => {
  it('parses the flag in both forms and refuses a missing value', () => {
    expect(parseExportArgs(['scan.json', '--out', 'b.zip', '--postscripts', 'ps.json']).postScripts).toBe('ps.json');
    expect(parseExportArgs(['scan.json', '--out', 'b.zip', '--postscripts=ps.json']).postScripts).toBe('ps.json');
    expect(() => parseExportArgs(['scan.json', '--out', 'b.zip', '--postscripts'])).toThrow(ExportUsageError);
  });

  it('writes a verified bundle and exits 0', async () => {
    const root = await tempRoot();
    const scan = join(root, 'scan.json');
    const ps = join(root, 'postscripts.json');
    const out = join(root, 'bundle.zip');
    const [sql] = ids();
    await writeFile(scan, JSON.stringify(document()));
    await writeFile(
      ps,
      JSON.stringify({
        schema: POSTSCRIPT_VERSION,
        steps: [
          markStep('sql-check', sql as string, 'verified'),
          { kind: 'report', id: 'sql-report', finding: sql as string, title: 'Report', text: 'body' },
        ],
      }),
    );
    const io = captureIo();
    expect(await runExport({ input: scan, out, check: true, postScripts: ps }, io)).toBe(0);
    expect(io.errLines).toEqual([]);
    expect(io.outLines.join('\n')).toContain('1 report(s)');
    expect((await readFile(out)).length).toBeGreaterThan(0);
  });

  it('writes a partial bundle and exits 1 when a step fails', async () => {
    const root = await tempRoot();
    const scan = join(root, 'scan.json');
    const ps = join(root, 'postscripts.json');
    const out = join(root, 'bundle.zip');
    await writeFile(scan, JSON.stringify(document()));
    await writeFile(
      ps,
      JSON.stringify({
        schema: POSTSCRIPT_VERSION,
        steps: [markStep('invented', 'cfnd_0000000000000000', 'verified')],
      }),
    );
    const io = captureIo();
    expect(await runExport({ input: scan, out, check: true, postScripts: ps }, io)).toBe(1);
    expect(io.errLines.join('\n')).toContain('postscript_failed:invented');
    expect((await readFile(out)).length).toBeGreaterThan(0);
  });

  it('writes nothing for a post-script that fails the allowlist', async () => {
    const root = await tempRoot();
    const scan = join(root, 'scan.json');
    const ps = join(root, 'postscripts.json');
    const out = join(root, 'bundle.zip');
    await writeFile(scan, JSON.stringify(document()));
    await writeFile(
      ps,
      JSON.stringify({ schema: POSTSCRIPT_VERSION, steps: [{ kind: 'shell', id: 'run', finding: 'x', command: 'id' }] }),
    );
    const io = captureIo();
    expect(await runExport({ input: scan, out, check: false, postScripts: ps }, io)).toBe(1);
    expect(io.errLines.join('\n')).toContain('must not run');
    await expect(readFile(out)).rejects.toThrow();
  });
});
