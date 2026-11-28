/**
 * A session, driven the way a client drives it.
 *
 * The assertions are about what reaches the client, not about internal state:
 * every test reads the messages the server wrote. That is the surface a person
 * sees, and it is where the false-clean defect would appear.
 *
 * The analysis and the proof are injected, so the session logic is tested without
 * a scanner binary and without a container. The real commands are exercised in
 * `tests/lsp/e2e.test.ts` and `tests/lsp/proof.test.ts`.
 */

import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createLanguageServer, COMMANDS, type LanguageServer } from '../../src/lsp/server.js';
import type { AnalysisOutcome } from '../../src/lsp/analysis.js';
import type { ProofOutcome } from '../../src/lsp/proof.js';
import { normaliseScan, type ContractFindingInput } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { FINDINGS, SCANNERS, baseInput, evidenceFor, providerForState } from '../contract/fixtures.js';

interface Sent {
  method?: string;
  id?: number | string | null;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: { code: number; message: string };
}

let root: string;
let sent: Sent[];
let server: LanguageServer;
let nextAnalysis: AnalysisOutcome;

async function reachableDocument(): Promise<ContractDocument> {
  return normaliseScan(
    baseInput({
      findings: [{ ...(FINDINGS[0] as ContractFindingInput), ...evidenceFor('reachable') }],
      // One scanner skipped, which is what a machine without the external
      // binaries really reports. The session must then say so on every open file.
      scanners: [
        SCANNERS[0] as ScannerReportLike,
        { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'trivy: not found on PATH' },
      ],
    }),
    new JudgementProtocol({ reachability: providerForState('reachable') }),
  );
}

type ScannerReportLike = Parameters<typeof baseInput>[0] extends never ? never : never;

/** A finding quiet enough that the coverage banner outranks it on its line. */
async function quietDocument(): Promise<ContractDocument> {
  return normaliseScan(
    baseInput({
      // Line 1, so the finding and the coverage banner start at the same place.
      findings: [{ ...(FINDINGS[0] as ContractFindingInput), severity: 'low', line: 1, ...evidenceFor('present') }],
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 1, findings: 1 },
        { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'trivy: not found on PATH' },
      ],
    }),
    new JudgementProtocol({ reachability: providerForState('present') }),
  );
}

function published(): Sent[] {
  return sent.filter((message) => message.method === 'textDocument/publishDiagnostics');
}

function lastPublishedFor(path: string): Array<Record<string, unknown>> {
  const matches = published().filter((message) => String(message.params?.['uri']).endsWith(path));
  const last = matches[matches.length - 1];
  return (last?.params?.['diagnostics'] as Array<Record<string, unknown>>) ?? [];
}

function messagesOf(code: string, path?: string): Array<Record<string, unknown>> {
  const source = path ? lastPublishedFor(path) : (published().pop()?.params?.['diagnostics'] as Array<Record<string, unknown>>) ?? [];
  return source.filter((diagnostic) => diagnostic['code'] === code);
}

async function send(method: string, params: unknown = {}, id?: number): Promise<Sent> {
  const before = sent.length;
  await server.handle({ jsonrpc: '2.0', method, params: params as Record<string, unknown>, ...(id === undefined ? {} : { id }) });
  if (id === undefined) return { method };
  const response = sent.slice(before).find((message) => message.id === id);
  if (!response) throw new Error(`no response to ${method}`);
  return response;
}

async function startSession(document: ContractDocument | AnalysisOutcome): Promise<void> {
  nextAnalysis = 'ok' in document ? document : { ok: true, document, startedAt: '', finishedAt: '2026-11-24T10:00:00.000Z', exitCode: 0, stderr: '' };
  server = createLanguageServer(
    { write: (message) => void sent.push(message as Sent), log: () => {} },
    { analyse: async () => nextAnalysis, root },
  );
  await send('initialize', { rootUri: `file://${root}`, capabilities: {} }, 1);
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'arniko-lsp-session-'));
  sent = [];
});

afterEach(() => {
  server?.close();
  rmSync(root, { recursive: true, force: true });
});

describe('the handshake', () => {
  it('advertises the four commands, code actions and hover', async () => {
    await startSession(await reachableDocument());
    const response = await send('initialize', { rootUri: `file://${root}`, capabilities: {} }, 2);
    const capabilities = (response.result as { capabilities: Record<string, unknown> }).capabilities;

    expect(capabilities['codeActionProvider']).toMatchObject({ codeActionKinds: ['quickfix'] });
    expect(capabilities['hoverProvider']).toBe(true);
    expect((capabilities['executeCommandProvider'] as { commands: string[] }).commands).toEqual([
      COMMANDS.analyse,
      COMMANDS.openEvidence,
      COMMANDS.prove,
      COMMANDS.openLocation,
    ]);
  });

  it('answers an unknown method with method-not-found rather than silence', async () => {
    await startSession(await reachableDocument());
    const response = await send('textDocument/nonsense', {}, 3);

    expect(response.error?.code).toBe(-32601);
  });

  it('answers an unknown command with invalid-params', async () => {
    await startSession(await reachableDocument());
    const response = await send('workspace/executeCommand', { command: 'arniko.dropTables', arguments: [] }, 4);

    expect(response.error?.code).toBe(-32602);
  });
});

describe('what reaches the client', () => {
  it('says nothing is a result yet before the first analysis finishes', async () => {
    await startSession(await reachableDocument());
    await send('textDocument/didOpen', {
      textDocument: { uri: `file://${root}/src/db.ts`, version: 1, languageId: 'typescript' },
    });

    const diagnostics = lastPublishedFor('/src/db.ts');
    expect(diagnostics.map((diagnostic) => diagnostic['code'])).toEqual(['arniko/not-analysed-yet']);
  });

  it('publishes one diagnostic per finding after an analysis, with its state', async () => {
    await startSession(await reachableDocument());
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 5);

    const diagnostics = lastPublishedFor('/src/db.ts');
    expect(diagnostics).toHaveLength(1);
    expect(String(diagnostics[0]?.['message'])).toContain('Reachable');
  });

  it('announces the coverage sentence where a client can show it', async () => {
    await startSession(await reachableDocument());
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 6);

    const announce = sent.filter((message) => message.method === 'arniko/analysis').pop();
    expect(announce?.params?.['state']).toBe('partial');
    expect(String(announce?.params?.['sentence'])).toContain('analysed part of this target');
  });

  it('replaces the findings with an error when the analysis cannot be read', async () => {
    await startSession(await reachableDocument());
    await send('textDocument/didOpen', {
      textDocument: { uri: `file://${root}/src/db.ts`, version: 1, languageId: 'typescript' },
    });
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 7);
    expect(messagesOf('arniko/finding', '/src/db.ts')).toHaveLength(1);

    nextAnalysis = {
      ok: false,
      failure: { kind: 'no_document', reason: 'the scan exited 1 and wrote no document', exitCode: 1, stderr: 'boom' },
    };
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 8);

    const diagnostics = lastPublishedFor('/src/db.ts');
    expect(messagesOf('arniko/finding', '/src/db.ts')).toHaveLength(0);
    expect(diagnostics[0]?.['code']).toBe('arniko/analysis-failed');
    expect(diagnostics[0]?.['severity']).toBe(1);
    expect(String(diagnostics[0]?.['message'])).toContain('wrote no document');
    expect(String(diagnostics[0]?.['message'])).toContain('Silence here is not a result');
  });

  it('clears a file it no longer reports rather than leaving the old claim on screen', async () => {
    await startSession(await reachableDocument());
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 9);
    expect(lastPublishedFor('/src/db.ts')).toHaveLength(1);

    nextAnalysis = {
      ok: true,
      document: await normaliseScan(
        baseInput({ findings: [], scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 1, findings: 0 }] }),
        new JudgementProtocol({}),
      ),
      startedAt: '',
      finishedAt: '2026-11-24T11:00:00.000Z',
      exitCode: 0,
      stderr: '',
    };
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 10);

    const clears = published().filter((message) => String(message.params?.['uri']).endsWith('/src/db.ts'));
    const lastCleared = (clears[clears.length - 1]?.params?.['diagnostics'] as unknown[] | undefined) ?? [];
    expect(lastCleared.length).toBe(0);
  });

  it('marks a dirty buffer and keeps the finding', async () => {
    await startSession(await reachableDocument());
    const uri = `file://${root}/src/db.ts`;
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 11);
    await send('textDocument/didOpen', { textDocument: { uri, version: 1, languageId: 'typescript' } });
    await send('textDocument/didChange', { textDocument: { uri, version: 2 }, contentChanges: [{ text: 'x' }] });

    const codes = lastPublishedFor('/src/db.ts').map((diagnostic) => diagnostic['code']);
    expect(codes).toContain('arniko/stale-positions');
    expect(codes).toContain('arniko/finding');
  });
});

describe('code actions', () => {
  it('offers the evidence for every finding, and a proof only where a template exists', async () => {
    const document = await reachableDocument();
    await startSession(document);
    const uri = `file://${root}/src/db.ts`;
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 12);
    await send('textDocument/didOpen', { textDocument: { uri, version: 1, languageId: 'typescript' } });

    const response = await send(
      'textDocument/codeAction',
      { textDocument: { uri }, range: { start: { line: 11, character: 0 }, end: { line: 11, character: 12 } }, context: { diagnostics: [] } },
      13,
    );
    const actions = response.result as Array<{ title: string; command: { command: string; arguments: unknown[] } }>;

    expect(actions.map((action) => action.command.command)).toContain(COMMANDS.openEvidence);
    // FINDINGS[0] is CWE-89, which has a template.
    expect(actions.map((action) => action.command.command)).toContain(COMMANDS.prove);
    expect(actions.map((action) => action.command.command)).toContain(COMMANDS.openLocation);
  });

  it('offers no proof for a CWE the verifier has no template for', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [{ ...(FINDINGS[0] as ContractFindingInput), cwe: 'CWE-798', ...evidenceFor('present') }],
        scanners: [SCANNERS[0] as ScannerReportLike],
      }),
      new JudgementProtocol({ reachability: providerForState('present') }),
    );
    await startSession(document);
    const uri = `file://${root}/src/db.ts`;
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 14);
    await send('textDocument/didOpen', { textDocument: { uri, version: 1, languageId: 'typescript' } });

    const response = await send(
      'textDocument/codeAction',
      { textDocument: { uri }, range: { start: { line: 11, character: 0 }, end: { line: 11, character: 12 } }, context: { diagnostics: [] } },
      15,
    );
    const commands = (response.result as Array<{ command: { command: string } }>).map((action) => action.command.command);

    expect(commands).toContain(COMMANDS.openEvidence);
    expect(commands).not.toContain(COMMANDS.prove);
  });

  it('offers nothing on a line with no finding', async () => {
    await startSession(await reachableDocument());
    const uri = `file://${root}/src/other.ts`;
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 16);

    const response = await send(
      'textDocument/codeAction',
      { textDocument: { uri }, range: { start: { line: 3, character: 0 }, end: { line: 3, character: 4 } }, context: { diagnostics: [] } },
      17,
    );

    expect(response.result).toEqual([]);
  });
});

describe('the evidence', () => {
  it('writes the evidence beside the workspace and asks the client to open it', async () => {
    await startSession(await reachableDocument());
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 18);
    const id = server.state().session?.document.findings[0]?.id ?? '';
    const response = await send('workspace/executeCommand', { command: COMMANDS.openEvidence, arguments: [id] }, 19);
    const result = response.result as { ok: boolean; path: string; markdown: string };

    expect(result.ok).toBe(true);
    expect(existsSync(result.path)).toBe(true);
    const written = readFileSync(result.path, 'utf8');
    expect(written).toContain('## What this does not tell you');
    expect(written).toContain('graph Arniko built');
    const show = sent.filter((message) => message.method === 'window/showDocument').pop();
    expect(String(show?.params?.['uri'])).toContain('.arniko/lsp/evidence/');
  });

  it('answers a hover with the state, the support and the coverage', async () => {
    await startSession(await reachableDocument());
    const uri = `file://${root}/src/db.ts`;
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 20);

    const response = await send('textDocument/hover', { textDocument: { uri }, position: { line: 11, character: 2 } }, 21);
    const value = String((response.result as { contents: { value: string } }).contents.value);

    expect(value).toContain('Reachable');
    expect(value).toContain('Support: graph_path');
    expect(value).toContain('scanners completed');
  });

  it('answers a hover on a line with no finding with null rather than prose', async () => {
    await startSession(await reachableDocument());
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 22);

    const response = await send(
      'textDocument/hover',
      { textDocument: { uri: `file://${root}/src/other.ts` }, position: { line: 1, character: 1 } },
      23,
    );

    expect(response.result).toBeNull();
  });
});

describe('hover on a line the coverage banner also uses', () => {
  it('answers with the finding, not with the banner', async () => {
    await startSession(await quietDocument());
    const uri = `file://${root}/src/db.ts`;
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 34);
    await send('textDocument/didOpen', { textDocument: { uri, version: 1, languageId: 'typescript' } });

    const published = lastPublishedFor('/src/db.ts');
    // The banner and the finding start on the same line, and the banner is the
    // more severe of the two, which is what made the first version answer null.
    expect(
      published.filter((diagnostic) => (diagnostic['range'] as { start: { line: number } }).start.line === 0).length,
    ).toBe(2);

    const response = await send('textDocument/hover', { textDocument: { uri }, position: { line: 0, character: 2 } }, 35);

    expect(response.result).not.toBeNull();
    expect(String((response.result as { contents: { value: string } }).contents.value)).toContain('Present');
  });
});

describe('running a proof', () => {
  it('promotes the finding only when the record says proven', async () => {
    const outcomes: ProofOutcome[] = [
      { verdict: 'inconclusive', reason: 'no container runtime is available', at: '2026-11-24T12:00:00.000Z', raw: null },
      { verdict: 'proven', reason: 'the injected payload reached the query', at: '2026-11-24T12:01:00.000Z', raw: null },
    ];
    await startSession(await reachableDocument());
    server = createLanguageServer(
      { write: (message) => void sent.push(message as Sent), log: () => {} },
      { analyse: async () => nextAnalysis, prove: async () => outcomes.shift() as ProofOutcome, root },
    );
    await send('initialize', { rootUri: `file://${root}`, capabilities: {} }, 24);
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 25);
    await send('textDocument/didOpen', {
      textDocument: { uri: `file://${root}/src/db.ts`, version: 1, languageId: 'typescript' },
    });
    const id = server.state().session?.document.findings[0]?.id ?? '';

    const findingDiagnostic = (): Record<string, unknown> | undefined =>
      lastPublishedFor('/src/db.ts').find((diagnostic) => diagnostic['code'] === 'arniko/finding');

    const first = await send('workspace/executeCommand', { command: COMMANDS.prove, arguments: [id] }, 26);
    expect((first.result as { verdict: string }).verdict).toBe('inconclusive');
    expect(String(findingDiagnostic()?.['message'])).toContain('Reachable');
    expect(String(findingDiagnostic()?.['message'])).toContain('Proof: inconclusive');

    const second = await send('workspace/executeCommand', { command: COMMANDS.prove, arguments: [id] }, 27);
    expect((second.result as { verdict: string }).verdict).toBe('proven');
    expect(String(findingDiagnostic()?.['message'])).toContain('Exploitable');
    expect(findingDiagnostic()?.['severity']).toBe(1);
  });

  it('drops the proof when a later analysis lands, because the record is about one tree', async () => {
    await startSession(await reachableDocument());
    server = createLanguageServer(
      { write: (message) => void sent.push(message as Sent), log: () => {} },
      {
        analyse: async () => nextAnalysis,
        prove: async () => ({ verdict: 'proven', reason: 'the payload reached the query', at: '2026-11-24T12:00:00.000Z', raw: null }) as ProofOutcome,
        root,
      },
    );
    await send('initialize', { rootUri: `file://${root}`, capabilities: {} }, 30);
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 31);
    await send('textDocument/didOpen', {
      textDocument: { uri: `file://${root}/src/db.ts`, version: 1, languageId: 'typescript' },
    });
    const id = server.state().session?.document.findings[0]?.id ?? '';
    await send('workspace/executeCommand', { command: COMMANDS.prove, arguments: [id] }, 32);
    const promoted = lastPublishedFor('/src/db.ts').find((diagnostic) => diagnostic['code'] === 'arniko/finding');
    expect(String(promoted?.['message'])).toContain('Exploitable');

    // The same finding id comes back from the next scan, and the proof must not.
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 33);
    const after = lastPublishedFor('/src/db.ts').find((diagnostic) => diagnostic['code'] === 'arniko/finding');

    expect(String(after?.['message'])).not.toContain('Exploitable');
    expect(String(after?.['message'])).not.toContain('Proof:');
    expect(String(after?.['message'])).toContain('Reachable');
  });

  it('refuses a proof for a finding the current result does not hold', async () => {
    await startSession(await reachableDocument());
    await send('workspace/executeCommand', { command: COMMANDS.analyse, arguments: [] }, 28);

    const response = await send('workspace/executeCommand', { command: COMMANDS.prove, arguments: ['fnd_missing'] }, 29);

    expect((response.result as { ok: boolean }).ok).toBe(false);
    expect((response.result as { verdict: string }).verdict).toBe('inconclusive');
  });
});

describe('an analysis that starts on initialized', () => {
  it('publishes without a command being run', async () => {
    await startSession(await reachableDocument());
    await send('initialized', {});
    const deadline = Date.now() + 2000;
    while (Date.now() < deadline && !published().some((message) => String(message.params?.['uri']).endsWith('/src/db.ts'))) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }

    expect(published().length).toBeGreaterThan(0);
  });
});
