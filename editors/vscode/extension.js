'use strict';

/**
 * The Arniko extension: a thin client for `arniko lsp`.
 *
 * Every decision about what a finding means lives in the server. This file maps
 * protocol messages onto editor objects and nothing else, because a second
 * opinion about a state in the editor is how two surfaces start disagreeing.
 *
 * Two details are load-bearing:
 *
 * - A diagnostics publish with an empty list clears that file. The server sends
 *   one only when it has an answer, and sends an error diagnostic when it does
 *   not, so an empty panel here always means the analysis ran. See `docs/lsp.md`.
 * - The status bar shows what the last analysis covered, not that Arniko is
 *   running. A green dot that means "no findings" would be the false-clean defect
 *   with a nicer colour.
 */

const vscode = require('vscode');
const { LspConnection } = require('./lspClient');

const SEVERITY = {
  1: vscode.DiagnosticSeverity.Error,
  2: vscode.DiagnosticSeverity.Warning,
  3: vscode.DiagnosticSeverity.Information,
  4: vscode.DiagnosticSeverity.Hint,
};

let connection = null;
let collection = null;
let statusItem = null;
let lastAnalysis = null;

function serverCommand() {
  const configured = vscode.workspace.getConfiguration('arniko').get('command');
  if (Array.isArray(configured) && configured.length > 0) {
    return { command: configured[0], args: configured.slice(1) };
  }
  return { command: 'arniko', args: ['lsp'] };
}

function toDiagnostic(entry) {
  const range = new vscode.Range(
    entry.range.start.line,
    entry.range.start.character,
    entry.range.end.line,
    entry.range.end.character,
  );
  const diagnostic = new vscode.Diagnostic(range, entry.message, SEVERITY[entry.severity] || vscode.DiagnosticSeverity.Information);
  diagnostic.source = entry.source;
  diagnostic.code = entry.code;
  return diagnostic;
}

function statusText(notice) {
  if (!notice) return '$(shield) Arniko: nothing analysed yet';
  if (notice.state === 'failed') return '$(shield) Arniko: analysis did not complete';
  if (notice.state === 'partial') return '$(shield) Arniko: part of this target';
  return '$(shield) Arniko: analysed';
}

async function showDocument(params) {
  const uri = vscode.Uri.parse(params.uri);
  const document = await vscode.workspace.openTextDocument(uri);
  const editor = await vscode.window.showTextDocument(document, { preview: true, preserveFocus: !params.takeFocus });
  if (params.selection) {
    const { start, end } = params.selection;
    const range = new vscode.Range(start.line, start.character, end.line, end.character);
    editor.selection = new vscode.Selection(range.start, range.end);
    editor.revealRange(range, vscode.TextEditorRevealType.InCenterIfOutsideViewport);
  }
}

function routeNotification(method, params) {
  if (method === 'textDocument/publishDiagnostics') {
    collection.set(vscode.Uri.parse(params.uri), (params.diagnostics || []).map(toDiagnostic));
    return;
  }
  if (method === 'arniko/analysis') {
    lastAnalysis = params;
    statusItem.text = statusText(params);
    statusItem.tooltip = params.sentence || '';
    statusItem.show();
    return;
  }
  if (method === 'window/showDocument') {
    showDocument(params).catch((error) => {
      vscode.window.showWarningMessage(`Arniko could not open the evidence file: ${error.message}`);
    });
    return;
  }
  if (method === 'window/showMessage') {
    const text = String(params.message || '');
    if (params.type === 1) vscode.window.showErrorMessage(text);
    else if (params.type === 2) vscode.window.showWarningMessage(text);
    else vscode.window.showInformationMessage(text);
    return;
  }
  if (method === 'arniko/proof') {
    const label = params.verdict === 'proven' ? 'proved' : `did not prove this finding (${params.verdict})`;
    vscode.window.showInformationMessage(`Arniko ${label}: ${params.reason}`);
  }
}

function sendDocument(method, document) {
  if (!connection) return;
  connection.notify(method, {
    textDocument: { uri: document.uri.toString(), version: document.version, languageId: document.languageId },
  });
}

async function activate(context) {
  collection = vscode.languages.createDiagnosticCollection('arniko');
  statusItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 90);
  statusItem.command = 'arniko.showStatus';
  statusItem.text = '$(shield) Arniko: nothing analysed yet';
  statusItem.show();

  const settings = vscode.workspace.getConfiguration('arniko');
  const { command, args } = serverCommand();
  const root = vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0];

  connection = new LspConnection({
    command,
    args,
    cwd: root ? root.uri.fsPath : undefined,
    log: (line) => {
      if (line) console.error(`[arniko lsp] ${line}`);
    },
  }).start();
  connection.onNotification(routeNotification);

  try {
    await connection.request('initialize', {
      processId: process.pid,
      clientInfo: { name: 'arniko-vscode' },
      rootUri: root ? root.uri.toString() : null,
      workspaceFolders: root ? [{ uri: root.uri.toString(), name: root.name }] : null,
      capabilities: {
        textDocument: { publishDiagnostics: { relatedInformation: true } },
        workspace: { workspaceFolders: true },
      },
      initializationOptions: {
        args: settings.get('args') || [],
        analyseOnSave: settings.get('analyseOnSave') !== false,
        analysisTimeoutMs: (settings.get('analysisTimeoutSeconds') || 600) * 1000,
      },
    });
    connection.notify('initialized', {});
  } catch (error) {
    vscode.window.showErrorMessage(`Arniko did not start: ${error.message}. Check the arniko.command setting.`);
    return;
  }

  context.subscriptions.push(
    collection,
    statusItem,
    vscode.commands.registerCommand('arniko.analyse', async () => {
      const result = await connection.request('workspace/executeCommand', { command: 'arniko.analyse', arguments: [] });
      const text = result && result.sentence ? result.sentence : 'Arniko finished an analysis.';
      if (result && result.ok) vscode.window.showInformationMessage(text);
      else vscode.window.showErrorMessage(text);
      return result;
    }),
    vscode.commands.registerCommand('arniko.showStatus', async () => {
      if (!lastAnalysis) {
        vscode.window.showInformationMessage('Arniko has not finished an analysis of this workspace.');
        return null;
      }
      vscode.window.showInformationMessage(lastAnalysis.sentence || statusText(lastAnalysis));
      return lastAnalysis;
    }),
    vscode.commands.registerCommand('arniko.showActions', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) return null;
      const uri = editor.document.uri.toString();
      const line = editor.selection.active.line;
      const actions = await connection.request('textDocument/codeAction', {
        textDocument: { uri },
        range: { start: { line, character: 0 }, end: { line: line + 1, character: 0 } },
        context: { diagnostics: [] },
      });
      if (!actions || actions.length === 0) {
        vscode.window.showInformationMessage('Arniko has no action for this line.');
        return null;
      }
      const picked = await vscode.window.showQuickPick(
        actions.map((action) => ({ label: action.title, action })),
        { placeHolder: 'Arniko' },
      );
      if (!picked) return null;
      const command = picked.action.command;
      if (!command) return null;
      return connection.request('workspace/executeCommand', {
        command: command.command,
        arguments: command.arguments || [],
      });
    }),
    // VS Code's own hover shows the diagnostic's message. This asks the server
    // for the verdict, the support and the coverage, which is the part a person
    // needs and the diagnostic text has no room for.
    vscode.languages.registerHoverProvider({ scheme: 'file' }, {
      async provideHover(document, position) {
        if (!connection) return undefined;
        let hover;
        try {
          hover = await connection.request('textDocument/hover', {
            textDocument: { uri: document.uri.toString() },
            position: { line: position.line, character: position.character },
          });
        } catch {
          return undefined;
        }
        const contents = hover && hover.contents;
        const value = typeof contents === 'string' ? contents : contents && contents.value;
        if (!value) return undefined;
        return new vscode.Hover(new vscode.MarkdownString(value));
      },
    }),
    vscode.workspace.onDidOpenTextDocument((document) => sendDocument('textDocument/didOpen', document)),
    vscode.workspace.onDidCloseTextDocument((document) => sendDocument('textDocument/didClose', document)),
    vscode.workspace.onDidChangeTextDocument((event) => {
      if (!connection) return;
      connection.notify('textDocument/didChange', {
        textDocument: { uri: event.document.uri.toString(), version: event.document.version },
        contentChanges: [{ text: event.document.getText() }],
      });
    }),
    vscode.workspace.onDidSaveTextDocument((document) => sendDocument('textDocument/didSave', document)),
  );

  for (const document of vscode.workspace.textDocuments) {
    if (document.uri.scheme === 'file') sendDocument('textDocument/didOpen', document);
  }

  context.subscriptions.push({ dispose: () => connection && connection.stop() });
}

function deactivate() {
  if (connection) connection.stop();
  connection = null;
}

module.exports = { activate, deactivate };
