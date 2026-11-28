/**
 * The language server: a session, six methods, and one rule about silence.
 *
 * The rule is in `diagnostics.ts`; this file decides when the rules run and what
 * the client is told. Three of its behaviours are not obvious from the protocol:
 *
 * - **A failed analysis clears the findings and keeps the silence loud.** When a
 *   run cannot be read, the previous document's diagnostics are withdrawn rather
 *   than kept: a diagnostic from a run three edits ago is a claim about text the
 *   analysis has not seen. The withdrawal is replaced at once by an error on
 *   every open file, so the file does not read as analysed and empty.
 * - **Nothing is published until an analysis finishes.** Before that, open files
 *   carry "nothing is a result yet". The alternative is an empty panel, which in
 *   an editor means "no problems".
 * - **The server never invents a position.** A buffer with unsaved edits keeps
 *   the findings of the saved file plus a warning naming the analysis time. The
 *   server does not chase the edits: it has not analysed them.
 *
 * Long work is serialised. One analysis at a time, with a queued re-run, because
 * two scans writing one result is how an editor shows a mix of two trees.
 */

import { readFileSync } from 'node:fs';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { analyse as runAnalysis, defaultCommand, explainFailure, type AnalysisFailure, type Analyzer } from './analysis.js';
import {
  diagnosticsFor,
  failureDiagnostics,
  summariseCoverage,
  type CoverageNotice,
  type LspDiagnostic,
  type ProofNote,
} from './diagnostics.js';
import { evidenceMarkdown, evidenceSummary } from './evidence.js';
import { runProof as runProofCheck, proofArguments, type Prover } from './proof.js';
import type { RpcMessage } from './protocol.js';
import type { ContractDocument, ContractFinding } from '../contract/types.js';

export const SERVER_NAME = 'arniko-lsp';

/** The commands the server advertises. A client's manifest names these. */
export const COMMANDS = {
  analyse: 'arniko.analyse',
  openEvidence: 'arniko.openEvidence',
  prove: 'arniko.prove',
  openLocation: 'arniko.openLocation',
} as const;

export const CODE_ACTION_KINDS = ['quickfix'] as const;

export interface LspSettings {
  /** The command that runs the scan, and its leading arguments. */
  command: string[];
  /** Extra `arniko scan` arguments. */
  args: string[];
  /** Whether a save starts an analysis. */
  analyseOnSave: boolean;
  /** Wall clock for one analysis. */
  analysisTimeoutMs: number;
  /** Wall clock for one proof. */
  proofTimeoutMs: number;
}

export const DEFAULT_SETTINGS: LspSettings = {
  command: [],
  args: [],
  analyseOnSave: true,
  analysisTimeoutMs: 10 * 60 * 1000,
  proofTimeoutMs: 5 * 60 * 1000,
};

export interface LspTransport {
  write: (message: unknown) => void | Promise<void>;
  log: (message: string) => void;
}

export interface ServerDeps {
  analyse?: Analyzer;
  prove?: Prover;
  /** Used when the client opens no folder. */
  root?: string | null;
  settings?: Partial<LspSettings>;
  /** Overrides the settings' command when the caller resolved one itself. */
  command?: string[];
}

interface OpenDocument {
  /** Absolute path on disk. */
  path: string;
  /** The version the client last reported, or null when it reported none. */
  version: number | null;
  /**
   * How the text has moved since the analysis read it: an editor buffer with
   * unsaved edits, or a file written to disk after the scan. Null when the
   * analysis describes what is in front of the person.
   */
  stale: 'unsaved' | 'saved' | null;
}

interface Session {
  document: ContractDocument;
  at: string;
  notice: CoverageNotice;
}

export interface LanguageServer {
  handle: (message: RpcMessage) => Promise<void>;
  /** The session's state, for tests and for a client that asks. */
  state: () => {
    session: Session | null;
    failure: AnalysisFailure | null;
    published: ReadonlyMap<string, LspDiagnostic[]>;
    running: boolean;
  };
  /** Stops accepting work. Used by the stdio driver on `exit`. */
  close: () => void;
}

function serverVersion(): string {
  try {
    const manifest = fileURLToPath(new URL('../../package.json', import.meta.url));
    return JSON.parse(readFileSync(manifest, 'utf8')).version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

export function createLanguageServer(transport: LspTransport, deps: ServerDeps = {}): LanguageServer {
  const settings: LspSettings = { ...DEFAULT_SETTINGS, ...deps.settings };
  const analyse = deps.analyse ?? runAnalysis;
  const prove = deps.prove ?? runProofCheck;
  const version = serverVersion();

  let root: string | null = deps.root ?? null;
  /** Folders the client opened beyond the one this server analyses. */
  let extraFolders = 0;
  let session: Session | null = null;
  let failure: AnalysisFailure | null = null;
  const documents = new Map<string, OpenDocument>();
  const published = new Map<string, LspDiagnostic[]>();
  const proofs = new Map<string, ProofNote>();
  let running = false;
  let queued = false;
  let closed = false;
  let inFlight: Promise<unknown> | null = null;
  let lastNoticeKey: string | null = null;

  let analysisCommand = deps.command ?? (settings.command.length > 0 ? settings.command : defaultCommand());

  function send(message: unknown): void {
    if (closed) return;
    void transport.write(message);
  }

  function notify(method: string, params: unknown): void {
    send({ jsonrpc: '2.0', method, params });
  }

  function showMessage(type: 1 | 2 | 3, message: string): void {
    notify('window/showMessage', { type, message });
  }

  function openFiles(): string[] {
    return [...documents.values()].map((document) => document.path);
  }

  function staleFiles(): Map<string, 'unsaved' | 'saved'> {
    const stale = new Map<string, 'unsaved' | 'saved'>();
    for (const document of documents.values()) {
      if (document.stale) stale.set(document.path, document.stale);
    }
    return stale;
  }

  function pathOf(uri: string): string {
    try {
      return fileURLToPath(uri);
    } catch {
      return uri;
    }
  }

  function publishEverything(): void {
    const open = openFiles();
    let byFile: Map<string, LspDiagnostic[]>;
    if (failure) {
      byFile = failureDiagnostics(open, {
        kind: failure.kind,
        reason: failure.reason,
        detail: failure.stderr ? explainFailure(failure) : null,
      });
    } else if (!session) {
      byFile = diagnosticsFor({
        document: emptyDocument(),
        root: root ?? '',
        openFiles: open,
        pending: true,
      }).byFile;
    } else {
      byFile = diagnosticsFor({
        document: session.document,
        root: root ?? '',
        openFiles: open,
        staleFiles: staleFiles(),
        extraFolders,
        analysedAt: session.at,
        proofs,
      }).byFile;
    }

    const targets = new Set<string>([...byFile.keys(), ...open]);
    for (const file of targets) {
      const diagnostics = byFile.get(file) ?? [];
      published.set(file, diagnostics);
      notify('textDocument/publishDiagnostics', {
        uri: file.startsWith('file:') ? file : pathToFileURL(file).toString(),
        diagnostics,
      });
    }
    for (const file of [...published.keys()]) {
      if (targets.has(file)) continue;
      published.delete(file);
      notify('textDocument/publishDiagnostics', {
        uri: file.startsWith('file:') ? file : pathToFileURL(file).toString(),
        diagnostics: [],
      });
    }
  }

  function announce(): void {
    if (!session && !failure) return;
    const notice = session?.notice ?? null;
    const payload = {
      state: failure ? 'failed' : notice?.state ?? 'partial',
      sentence: failure
        ? `Arniko has no analysis result for this workspace: ${failure.reason}. Silence here is not a result.`
        : notice?.sentence ?? '',
      at: session?.at ?? null,
      target: session?.document.scan.target ?? null,
      findings: session?.document.findings.length ?? 0,
      scanners: session
        ? {
            requested: session.document.coverage.requested,
            completed: session.document.coverage.completed,
            skipped: session.document.coverage.skipped,
            failed: session.document.coverage.failed,
          }
        : null,
      graph: notice?.graphStatus ?? null,
      unplaceable: notice?.unplaceable ?? null,
      policySuppressed: notice?.policySuppressed ?? null,
    };
    notify('arniko/analysis', payload);

    // Deduped on the sentence and not the run: a machine missing four scanners
    // would otherwise raise a toast on every save, and a person who turns a
    // surface off for noise sees nothing at all.
    const key = `${payload.state}:${payload.sentence}`;
    if (key === lastNoticeKey) return;
    lastNoticeKey = key;
    if (failure) {
      showMessage(1, payload.sentence);
    } else if (notice && notice.state !== 'complete') {
      showMessage(notice.state === 'failed' ? 1 : 2, notice.sentence);
    }
  }

  function applyOutcome(outcome: Awaited<ReturnType<Analyzer>>): void {
    if (outcome.ok) {
      failure = null;
      session = {
        document: outcome.document,
        at: outcome.finishedAt,
        notice: summariseCoverage(outcome.document, root ?? undefined, extraFolders),
      };
      // A proof is evidence about the analysis that asked for it, and a finding
      // id is stable across runs (`src/contract/normalise.ts`), so keeping one
      // would let an `exploitable` from an earlier tree stand over a finding the
      // current analysis calls `present`. The overlay is dropped with the
      // analysis it belongs to.
      proofs.clear();
      // A file written before this run started is now described by it. A buffer
      // with unsaved edits is not: the scan read the disk, and the person is
      // still looking at text it never saw.
      for (const document of documents.values()) {
        if (document.stale === 'saved') document.stale = null;
      }
    } else {
      session = null;
      failure = outcome.failure;
      proofs.clear();
    }
    publishEverything();
    announce();
  }

  async function analyseNow(): Promise<void> {
    if (root === null) {
      failure = {
        kind: 'command_missing',
        reason: 'no workspace folder was given, so there is nothing to analyse',
        exitCode: null,
        stderr: '',
      };
      publishEverything();
      announce();
      return;
    }
    if (running) {
      queued = true;
      if (inFlight) await inFlight;
      return;
    }
    running = true;
    inFlight = (async () => {
      try {
        const outcome = await analyse({
          root,
          command: analysisCommand,
          args: settings.args,
          timeoutMs: settings.analysisTimeoutMs,
        });
        applyOutcome(outcome);
      } catch (error) {
        applyOutcome({
          ok: false,
          failure: {
            kind: 'crashed',
            reason: `the analysis could not be run: ${error instanceof Error ? error.message : String(error)}`,
            exitCode: null,
            stderr: '',
          },
        });
      } finally {
        running = false;
        inFlight = null;
      }
      if (queued) {
        queued = false;
        await analyseNow();
      }
    })();
    await inFlight;
  }

  /**
   * Settings a client sends at startup: the scan's extra arguments, whether a
   * save re-analyses, and the two wall clocks. Each is taken only when it has the
   * shape it claims, because a string where an array belongs would reach the
   * spawn call as a mangled argument list.
   */
  function applyInitializationOptions(raw: unknown): void {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return;
    const options = raw as Record<string, unknown>;
    const configured = options['command'];
    if (Array.isArray(configured) && configured.length > 0 && configured.every((entry) => typeof entry === 'string')) {
      analysisCommand = configured as string[];
    }
    const args = options['args'];
    if (Array.isArray(args) && args.every((entry) => typeof entry === 'string')) {
      settings.args = args as string[];
    }
    const onSave = options['analyseOnSave'];
    if (typeof onSave === 'boolean') settings.analyseOnSave = onSave;
    const timeout = options['analysisTimeoutMs'];
    if (typeof timeout === 'number' && Number.isFinite(timeout) && timeout > 0) settings.analysisTimeoutMs = timeout;
    const proofTimeout = options['proofTimeoutMs'];
    if (typeof proofTimeout === 'number' && Number.isFinite(proofTimeout) && proofTimeout > 0) {
      settings.proofTimeoutMs = proofTimeout;
    }
  }

  function findingById(id: string): ContractFinding | null {
    return session?.document.findings.find((finding) => finding.id === id) ?? null;
  }

  function diagnosticsForUri(uri: string): LspDiagnostic[] {
    return published.get(pathOf(uri)) ?? [];
  }

  /**
   * The finding on a line, by preference for the most severe.
   *
   * The coverage banner sits on line 1 with a finding that starts there too, so
   * the selection has to be over diagnostics that carry a finding id. Selecting
   * the lowest severity number on the line picked the banner, which has no
   * finding, and hover answered nothing for an informational finding.
   */
  function findingAt(uri: string, line: number): LspDiagnostic | null {
    let best: LspDiagnostic | null = null;
    for (const diagnostic of diagnosticsForUri(uri)) {
      if (diagnostic.range.start.line !== line) continue;
      if (!diagnostic.data || !('findingId' in diagnostic.data)) continue;
      if (!best || diagnostic.severity < best.severity) best = diagnostic;
    }
    return best;
  }

  async function openEvidence(findingId: string): Promise<{ path: string; markdown: string } | null> {
    const finding = findingById(findingId);
    if (!finding || !session) {
      showMessage(2, 'Arniko has no analysis result that holds this finding. Run an analysis and try again.');
      return null;
    }
    const markdown = evidenceMarkdown(finding, session.document, {
      proof: proofs.get(findingId),
      analysedAt: session.at,
    });
    if (root === null) return { path: '', markdown };
    const path = `${root.replace(/[\\/]+$/, '')}/.arniko/lsp/evidence/${findingId}.md`;
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, markdown, 'utf8');
    notify('window/showDocument', { uri: pathToFileURL(path).toString(), takeFocus: false, external: false });
    return { path, markdown };
  }

  async function execute(commandName: string, args: unknown[]): Promise<unknown> {
    switch (commandName) {
      case COMMANDS.analyse:
        await analyseNow();
        return {
          ok: session !== null,
          state: failure ? 'failed' : session?.notice.state ?? 'partial',
          sentence: failure
            ? `Arniko has no analysis result for this workspace: ${failure.reason}.`
            : session?.notice.sentence ?? '',
          at: session?.at ?? null,
        };
      case COMMANDS.openEvidence: {
        const id = typeof args[0] === 'string' ? args[0] : null;
        if (!id) return { ok: false, reason: 'the request named no finding' };
        const evidence = await openEvidence(id);
        return evidence ? { ok: true, ...evidence } : { ok: false, reason: 'the finding is not in the current result' };
      }
      case COMMANDS.prove: {
        const id = typeof args[0] === 'string' ? args[0] : null;
        const finding = id ? findingById(id) : null;
        if (!finding || !session || root === null) {
          showMessage(2, 'Arniko has no analysis result that holds this finding, so no check can run.');
          return { ok: false, verdict: 'inconclusive', reason: 'the finding is not in the current result' };
        }
        const outcome = await prove({
          finding,
          root,
          command: analysisCommand,
          timeoutMs: settings.proofTimeoutMs,
        });
        proofs.set(finding.id, { verdict: outcome.verdict, reason: outcome.reason, at: outcome.at });
        publishEverything();
        notify('arniko/proof', {
          findingId: finding.id,
          verdict: outcome.verdict,
          reason: outcome.reason,
          at: outcome.at,
        });
        const sentence =
          outcome.verdict === 'proven'
            ? `The check ran and reproduced this finding. State is now exploitable: ${outcome.reason}`
            : `The check did not prove this finding (${outcome.verdict}): ${outcome.reason}`;
        showMessage(outcome.verdict === 'proven' ? 2 : 3, sentence);
        return { ok: true, verdict: outcome.verdict, reason: outcome.reason, at: outcome.at };
      }
      case COMMANDS.openLocation: {
        const file = typeof args[0] === 'string' ? args[0] : null;
        const line = typeof args[1] === 'number' ? args[1] : null;
        if (!file || line === null) return { ok: false, reason: 'the request named no location' };
        notify('window/showDocument', {
          uri: pathToFileURL(file).toString(),
          takeFocus: true,
          external: false,
          selection: { start: { line: Math.max(0, line - 1), character: 0 }, end: { line: Math.max(0, line - 1), character: 1 } },
        });
        return { ok: true, file, line };
      }
      default:
        throw new UnknownCommand(commandName);
    }
  }

  function codeActions(diagnostics: LspDiagnostic[]): unknown[] {
    const actions: unknown[] = [];
    for (const diagnostic of diagnostics) {
      const data = diagnostic.data;
      if (!data || !('findingId' in data)) continue;
      const finding = findingById(data.findingId);
      if (!finding) continue;
      actions.push({
        title: 'Arniko: show the evidence for this finding',
        kind: 'quickfix',
        diagnostics: [diagnostic],
        isPreferred: true,
        command: { title: 'show the evidence', command: COMMANDS.openEvidence, arguments: [finding.id] },
      });
      if (proofArguments(finding)) {
        actions.push({
          title: 'Arniko: run a proof for this finding',
          kind: 'quickfix',
          diagnostics: [diagnostic],
          command: { title: 'run a proof', command: COMMANDS.prove, arguments: [finding.id] },
        });
      }
      const hops = finding.path?.hops ?? [];
      const sink = hops[hops.length - 1];
      if (sink && hops.length > 0 && root !== null) {
        actions.push({
          title: `Arniko: open the sink of this path at ${sink.file}:${sink.line}`,
          kind: 'quickfix',
          diagnostics: [diagnostic],
          command: {
            title: 'open the sink',
            command: COMMANDS.openLocation,
            arguments: [`${root.replace(/[\\/]+$/, '')}/${sink.file}`, sink.line],
          },
        });
      }
    }
    return actions;
  }

  async function dispatch(method: string, params: Record<string, unknown>): Promise<unknown> {
    switch (method) {
      case 'initialize': {
        applyInitializationOptions(params['initializationOptions']);
        const chosen = rootFrom(params) ?? deps.root ?? null;
        root = chosen;
        const folders = params['workspaceFolders'];
        extraFolders = Array.isArray(folders) ? Math.max(0, folders.length - 1) : 0;
        return {
          capabilities: {
            textDocumentSync: { openClose: true, change: 1, save: { includeText: false } },
            codeActionProvider: { codeActionKinds: [...CODE_ACTION_KINDS] },
            executeCommandProvider: { commands: Object.values(COMMANDS) },
            hoverProvider: true,
          },
          serverInfo: { name: SERVER_NAME, version },
          instructions:
            'Arniko security scanner. Diagnostics carry the finding state. A run that did not complete is reported as an error rather than as an empty result.',
        };
      }
      case 'initialized':
        void analyseNow();
        return undefined;
      case 'shutdown':
        return null;
      case 'textDocument/hover': {
        const uri = stringAt(params, ['textDocument', 'uri']);
        const position = positionAt(params);
        if (!uri || !position) return null;
        const diagnostic = findingAt(uri, position.line);
        const id = diagnostic?.data && 'findingId' in diagnostic.data ? diagnostic.data.findingId : null;
        const finding = id ? findingById(id) : null;
        if (!finding || !session) return null;
        return {
          contents: {
            kind: 'markdown',
            value: evidenceSummary(finding, session.document, {
              proof: proofs.get(finding.id),
              analysedAt: session.at,
            }),
          },
          range: diagnostic?.range ?? null,
        };
      }
      case 'textDocument/codeAction': {
        const uri = stringAt(params, ['textDocument', 'uri']);
        if (!uri) return [];
        const context = params['context'];
        const given = context && typeof context === 'object' && Array.isArray((context as { diagnostics?: unknown }).diagnostics)
          ? ((context as { diagnostics: LspDiagnostic[] }).diagnostics)
          : [];
        const diagnostics = given.length > 0 ? given : diagnosticsForUri(uri);
        return codeActions(diagnostics);
      }
      case 'workspace/executeCommand': {
        const commandName = typeof params['command'] === 'string' ? params['command'] : '';
        const args = Array.isArray(params['arguments']) ? params['arguments'] : [];
        return execute(commandName, args);
      }
      case 'textDocument/didOpen': {
        const uri = stringAt(params, ['textDocument', 'uri']);
        const textDocument = params['textDocument'];
        if (!uri) return undefined;
        documents.set(uri, {
          path: pathOf(uri),
          version: typeof (textDocument as { version?: unknown })?.version === 'number' ? (textDocument as { version: number }).version : null,
          stale: null,
        });
        publishEverything();
        return undefined;
      }
      case 'textDocument/didChange': {
        const uri = stringAt(params, ['textDocument', 'uri']);
        if (!uri) return undefined;
        const existing = documents.get(uri);
        if (!existing) return undefined;
        const textDocument = params['textDocument'] as { version?: unknown } | undefined;
        existing.version = typeof textDocument?.version === 'number' ? textDocument.version : existing.version;
        existing.stale = 'unsaved';
        publishEverything();
        return undefined;
      }
      case 'textDocument/didSave': {
        const uri = stringAt(params, ['textDocument', 'uri']);
        if (!uri) return undefined;
        const existing = documents.get(uri);
        // The file on disk now differs from what the analysis read, whether or
        // not a new analysis starts. Saying so until one lands is the difference
        // between an old claim and a current one.
        if (existing) existing.stale = 'saved';
        if (settings.analyseOnSave) void analyseNow();
        else publishEverything();
        return undefined;
      }
      case 'textDocument/didClose': {
        const uri = stringAt(params, ['textDocument', 'uri']);
        if (uri) documents.delete(uri);
        publishEverything();
        return undefined;
      }
      case 'workspace/didChangeWatchedFiles':
        // A file changed behind the analysis. The next save or command
        // re-analyses; until then the diagnostics on screen describe the tree
        // the analysis read, which is the only claim they ever made.
        return undefined;
      default:
        throw new MethodNotFound(method);
    }
  }

  async function handle(message: RpcMessage): Promise<void> {
    if (closed) return;
    const isRequest = message.id !== undefined && message.id !== null;
    const method = typeof message.method === 'string' ? message.method : null;
    if (method === 'exit') {
      closed = true;
      return;
    }
    if (!method) return;
    const params = typeof message.params === 'object' && message.params !== null && !Array.isArray(message.params)
      ? (message.params as Record<string, unknown>)
      : {};

    if (!isRequest) {
      try {
        await dispatch(method, params);
      } catch (error) {
        transport.log(`${method} failed: ${error instanceof Error ? error.message : String(error)}`);
      }
      return;
    }

    const id = message.id;
    try {
      const result = await dispatch(method, params);
      send({ jsonrpc: '2.0', id, result: result ?? null });
    } catch (error) {
      if (error instanceof MethodNotFound) {
        send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${error.method}` } });
      } else if (error instanceof UnknownCommand) {
        send({ jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown command: ${error.command}` } });
      } else {
        const message = error instanceof Error ? error.message : String(error);
        transport.log(`${method} failed: ${message}`);
        send({ jsonrpc: '2.0', id, error: { code: -32603, message } });
      }
    }
  }

  return {
    handle,
    state: () => ({ session, failure, published, running }),
    close: () => {
      closed = true;
    },
  };
}

/**
 * A document with no findings and no coverage, used only to ask for the
 * "nothing is a result yet" banner. It is never published as a result: the
 * `pending` flag in `diagnosticsFor` replaces the coverage sentence.
 */
function emptyDocument(): ContractDocument {
  return {
    $schema: 'urn:arniko:findings:2',
    schema: 'arniko.findings/2',
    engine: { name: 'arniko', version: '0.0.0', contract: 'arniko.findings/2', judges: [], binders: [] },
    scan: { id: 'pending', status: 'pending', target: { kind: 'unknown', value: null }, startedAt: null, completedAt: null, durationMs: null, error: null },
    scanners: [],
    coverage: {
      requested: 0,
      completed: 0,
      skipped: 0,
      failed: 0,
      skippedScanners: [],
      failedScanners: [],
      notLocated: 0,
      analysis: null,
    },
    summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
    states: { exploitable: 0, reachable: 0, present: 0, unreachable: 0, not_applicable: 0, unknown: 0 },
    bindings: [],
    findings: [],
    policy: null,
  };
}

function rootFrom(params: Record<string, unknown>): string | null {
  const folders = params['workspaceFolders'];
  if (Array.isArray(folders) && folders.length > 0) {
    const first = folders[0] as { uri?: unknown };
    if (typeof first?.uri === 'string') return pathFromUri(first.uri);
  }
  const rootUri = params['rootUri'];
  if (typeof rootUri === 'string') return pathFromUri(rootUri);
  const rootPath = params['rootPath'];
  if (typeof rootPath === 'string') return rootPath;
  return null;
}

function pathFromUri(uri: string): string {
  try {
    return fileURLToPath(uri);
  } catch {
    return uri;
  }
}

function stringAt(params: Record<string, unknown>, path: string[]): string | null {
  let current: unknown = params;
  for (const key of path) {
    if (typeof current !== 'object' || current === null) return null;
    current = (current as Record<string, unknown>)[key];
  }
  return typeof current === 'string' ? current : null;
}

function positionAt(params: Record<string, unknown>): { line: number; character: number } | null {
  const position = params['position'];
  if (typeof position !== 'object' || position === null) return null;
  const line = (position as { line?: unknown }).line;
  const character = (position as { character?: unknown }).character;
  if (typeof line !== 'number' || typeof character !== 'number') return null;
  return { line, character };
}

class MethodNotFound extends Error {
  constructor(readonly method: string) {
    super(`Method not found: ${method}`);
  }
}

class UnknownCommand extends Error {
  constructor(readonly command: string) {
    super(`Unknown command: ${command}`);
  }
}
