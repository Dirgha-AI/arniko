/**
 * The editor manifests, checked against the server they talk to.
 *
 * A manifest drifts silently. A command renamed in `src/lsp/server.ts` leaves the
 * VS Code contribution pointing at a name the server does not answer, and the
 * person who finds out is a user whose menu item does nothing. The check is cheap:
 * every `arniko.<something>` string in the two clients must be a name the server
 * advertises, or one of the two the client implements itself.
 *
 * The Lua file is read rather than executed unless a Neovim binary is available.
 * `tests/lsp/neovim.test.ts` runs it for real when one is.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { COMMANDS } from '../../src/lsp/server.js';

const ROOT = resolve(__dirname, '../..');
const read = (...parts: string[]): string => readFileSync(join(ROOT, ...parts), 'utf8');

const MANIFEST = JSON.parse(read('editors', 'vscode', 'package.json')) as {
  name: string;
  engines: { vscode: string };
  main: string;
  activationEvents: string[];
  contributes: {
    commands: Array<{ command: string; title: string }>;
    configuration: { properties: Record<string, { type: string; default: unknown }> };
    menus: Record<string, Array<{ command: string }>>;
  };
};

/** The commands the extension registers on the client side. */
const CLIENT_COMMANDS = ['arniko.showActions', 'arniko.showStatus'];

describe('the VS Code manifest', () => {
  it('points at a file that exists', () => {
    expect(existsSync(join(ROOT, 'editors', 'vscode', MANIFEST.main))).toBe(true);
  });

  it('activates without the user opening a file first', () => {
    expect(MANIFEST.activationEvents).toContain('onStartupFinished');
    expect(MANIFEST.engines.vscode).toMatch(/^\^1\./);
  });

  it('contributes the command the server answers for a manual analysis', () => {
    const contributed = MANIFEST.contributes.commands.map((entry) => entry.command);
    expect(contributed).toContain(COMMANDS.analyse);
    for (const command of CLIENT_COMMANDS) expect(contributed).toContain(command);
  });

  it('registers every command it contributes', () => {
    const extension = read('editors', 'vscode', 'extension.js');
    for (const entry of MANIFEST.contributes.commands) {
      expect(extension, `${entry.command} is contributed but never registered`).toContain(
        `registerCommand('${entry.command}'`,
      );
    }
  });

  it('offers the settings the extension reads', () => {
    const properties = MANIFEST.contributes.configuration.properties;
    for (const setting of ['arniko.command', 'arniko.args', 'arniko.analyseOnSave', 'arniko.analysisTimeoutSeconds']) {
      expect(properties[setting], `${setting} is read by the extension and absent from the manifest`).toBeDefined();
    }
    const extension = read('editors', 'vscode', 'extension.js');
    expect(extension).toContain("get('args')");
    expect(extension).toContain("get('analyseOnSave')");
  });

  it('names only commands the server or the client answers', () => {
    const known = new Set<string>([...Object.values(COMMANDS), ...CLIENT_COMMANDS]);
    for (const file of ['extension.js', 'lspClient.js']) {
      const source = read('editors', 'vscode', file);
      for (const match of source.matchAll(/['"](arniko\.[a-zA-Z]+)['"]/g)) {
        expect(known.has(match[1] as string), `${file} names '${match[1]}', which nothing answers`).toBe(true);
      }
    }
  });
});

describe('the Neovim configuration', () => {
  const lua = read('editors', 'neovim', 'lua', 'arniko.lua');

  it('starts the same server binary the extension starts', () => {
    expect(lua).toContain("cmd = config.cmd or { 'arniko', 'lsp' }");
    expect(lua).toContain('vim.lsp.start');
  });

  it('resolves the root per buffer and never falls back to the working directory', () => {
    expect(lua).toContain('local function project_root(bufnr)');
    expect(lua).toContain('vim.fs.root(bufnr or 0, ROOT_MARKERS)');
    expect(lua).toContain('BufReadPost');
    expect(lua).not.toContain('vim.fn.getcwd()');
    // With no marker the analysis covers the buffer's own directory, and says so.
    expect(lua).toContain('vim.fs.dirname(name)');
    expect(lua).toContain('no project marker above this file');
  });

  it('anchors the analysis at the project root, not the buffer', () => {
    expect(lua).toContain('root_dir');
    expect(lua).toContain('vim.fs.root');
    expect(lua).toMatch(/the project root above the buffer/);
    expect(lua).toMatch(/never the working directory|It is never/);
  });

  it('does not override the hover keymap Neovim already provides', () => {
    // `K` is `vim.lsp.buf.hover()`, which reaches the server's markdown. A local
    // remap here would replace it with something this module cannot guarantee.
    expect(lua).not.toMatch(/keymap\.set\('n', 'K'/);
    expect(lua).toContain('vim.lsp.buf.hover()');
  });

  it('handles the message a stock client drops', () => {
    expect(lua).toContain("vim.lsp.handlers['window/showDocument']");
    expect(lua).toContain("vim.lsp.handlers['arniko/analysis']");
  });

  it('names only commands the server answers', () => {
    const known = new Set<string>(Object.values(COMMANDS));
    for (const match of lua.matchAll(/command = '([a-zA-Z.]+)'/g)) {
      expect(known.has(match[1] as string), `arniko.lua names '${match[1]}', which the server does not answer`).toBe(true);
    }
    for (const match of lua.matchAll(/'(arniko\/[a-z]+)'/g)) {
      expect(['arniko/analysis'].includes(match[1] as string)).toBe(true);
    }
  });

  it('documents the three commands it creates', () => {
    for (const command of ['ArnikoAnalyse', 'ArnikoStatus', 'ArnikoEvidence']) {
      expect(lua).toContain(command);
      expect(lua).toContain(`:${command}`);
    }
  });
});
