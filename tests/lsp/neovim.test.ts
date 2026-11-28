/**
 * The Neovim configuration, run by a real Neovim.
 *
 * A Lua file that is only read is not a configuration that works. This drives
 * `editors/neovim/lua/arniko.lua` through a headless Neovim against the built
 * server and reads back what `vim.diagnostic` holds, so the claims in that file
 * are checked by the client that has to honour them.
 *
 * Neovim is not a dependency of this repository, so the suite skips when no
 * binary is available. Point `NVIM_BIN` at one to include it; the report for this
 * change says which binary it ran with and what the run printed.
 */

import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const fixture = join(repoRoot, 'tests', 'fixtures', 'lsp-workspace');

function findNvim(): string | null {
  const configured = process.env['NVIM_BIN'];
  if (configured && existsSync(configured)) return configured;
  const which = spawnSync('which', ['nvim'], { encoding: 'utf8' });
  const path = which.stdout?.trim();
  return path && existsSync(path) ? path : null;
}

const nvim = findNvim();

interface Result {
  ok: boolean;
  pendingSeen: boolean;
  diagnostics: Array<{ severity: number; code: string; lnum: number; message: string; source: string }>;
}

let workspace: string;
let result: Result | null = null;
let failure: string | null = null;

beforeAll(() => {
  if (!nvim) return;
  if (!existsSync(cli)) throw new Error(`No built CLI at ${cli}. Run \`pnpm build\` first.`);

  workspace = mkdtempSync(join(tmpdir(), 'arniko-lsp-nvim-'));
  cpSync(fixture, workspace, { recursive: true });
  const keyId = ['AKIA', 'QYLPMN5HH3OZ7K6A'].join('');
  const secret = ['vJ9kQ2mX7pLr4TsW8', 'yBn6HcD3fGa1ZeU0iRo5PqK'].join('');
  writeFileSync(
    join(workspace, 'app', 'credentials.env'),
    `AWS_ACCESS_KEY_ID=${keyId}\nAWS_SECRET_ACCESS_KEY=${secret}\n`,
    'utf8',
  );

  const output = join(workspace, 'diagnostics.json');
  const driver = join(workspace, 'drive.lua');
  writeFileSync(
    driver,
    `
local ROOT = ${JSON.stringify(repoRoot)}
local WS = ${JSON.stringify(workspace)}
local OUT = ${JSON.stringify(output)}
vim.opt.rtp:append(ROOT .. '/editors/neovim')
vim.cmd('edit ' .. WS .. '/app/credentials.env')
require('arniko').setup({
  cmd = { ${JSON.stringify(process.execPath)}, ROOT .. '/dist/cli.js', 'lsp' },
  root_dir = WS,
  args = { '--tools', 'arniko-secrets' },
})

local pendingSeen = false
local function codes()
  local found = {}
  for _, d in ipairs(vim.diagnostic.get(0)) do found[d.code] = true end
  return found
end

local function hasFinding()
  local seen = codes()
  if seen['arniko/not-analysed-yet'] then pendingSeen = true end
  return seen['arniko/finding'] == true
end

local ok = vim.wait(60000, hasFinding, 100)
local out = { ok = ok, pendingSeen = pendingSeen, diagnostics = {} }
for _, d in ipairs(vim.diagnostic.get(0)) do
  table.insert(out.diagnostics, {
    severity = d.severity,
    code = d.code,
    lnum = d.lnum,
    message = d.message,
    source = d.source,
  })
end
vim.fn.writefile({ vim.json.encode(out) }, OUT)
vim.cmd('qa!')
`,
    'utf8',
  );

  const run = spawnSync(nvim, ['--headless', '-u', 'NONE', '-l', driver], {
    encoding: 'utf8',
    env: { ...process.env, ARNIKO_LOG_LEVEL: 'error', PATH: '' },
    timeout: 120_000,
  });
  if (!existsSync(output)) {
    failure = `neovim exited ${run.status}: ${run.stderr || run.stdout}`;
    return;
  }
  result = JSON.parse(readFileSync(output, 'utf8')) as Result;
});

afterAll(() => {
  if (workspace) rmSync(workspace, { recursive: true, force: true });
});

describe.skipIf(!nvim)('arniko in a real Neovim', () => {
  it('starts the server and receives a finding on its line', () => {
    if (failure) throw new Error(failure);
    expect(result?.ok).toBe(true);

    const finding = result?.diagnostics.find((diagnostic) => diagnostic.code === 'arniko/finding');
    expect(finding, 'no finding diagnostic reached vim.diagnostic').toBeDefined();
    expect(finding?.lnum).toBe(0);
    expect(finding?.severity).toBe(1);
    expect(finding?.source).toBe('arniko');
    expect(finding?.message).toMatch(/\b(Exploitable|Reachable|Present|Unreachable|Not applicable|Unknown)\b/);
    expect(finding?.message).toContain('confidence');
  });

  it('shows that nothing is a result yet until the analysis lands', () => {
    if (failure) throw new Error(failure);
    expect(result?.pendingSeen).toBe(true);
  });

  it('labels every diagnostic as Arniko`s, so a filter can find them', () => {
    if (failure) throw new Error(failure);
    for (const diagnostic of result?.diagnostics ?? []) expect(diagnostic.source).toBe('arniko');
  });
});
