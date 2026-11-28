--- Arniko in Neovim: findings as diagnostics, with the state each one carries.
---
--- The server is `arniko lsp`, the same one the VS Code extension talks to, so
--- everything about what a finding means is decided in one place. This file
--- starts it for the project each buffer belongs to and adds three commands:
---
---   :ArnikoAnalyse   run an analysis now
---   :ArnikoStatus    show what the last analysis covered
---   :ArnikoEvidence  show the evidence for the diagnostic under the cursor
---
--- `<leader>ca` opens the actions for the line, through Neovim's own code-action
--- handler: the server answers a code action with a command, Neovim sends that
--- command back to the server, and the server opens the evidence file.
---
--- `K` on a diagnostic asks the server for the verdict, the support and the
--- coverage. That is `vim.lsp.buf.hover()` on Neovim's default keymap, so nothing
--- here overrides it.
---
--- The one message a stock client drops is `window/showDocument`, which the
--- server sends as a notification so a client with no handler is not left
--- holding a request id. The handler below makes it open the file.

local M = {}

local ROOT_MARKERS = { 'arniko.json', 'package.json', 'pnpm-lock.yaml', 'Cargo.toml', 'go.mod', 'pyproject.toml', '.git' }

local config = {}

--- The last `arniko/analysis` sentence, kept for `:ArnikoStatus`.
local last_analysis = nil

--- Where an analysis should run: the project root above the buffer.
---
--- The marker decides when there is one. When there is none, the answer is the
--- buffer's own directory, which is bounded and belongs to the file. It is never
--- the working directory: that would scan whatever shell Neovim was started from
--- and answer a question nobody asked. The narrowing is announced once.
local warned = false

local function project_root(bufnr)
  local found = vim.fs.root(bufnr or 0, ROOT_MARKERS)
  if found then return found end
  local name = vim.api.nvim_buf_get_name(bufnr or 0)
  if name == '' then return nil end
  local directory = vim.fs.dirname(name)
  if not warned then
    warned = true
    vim.notify(
      'Arniko: no project marker above this file, so the analysis covers ' .. directory,
      vim.log.levels.INFO
    )
  end
  return directory
end

local function show_document(_, params)
  if type(params) ~= 'table' or type(params.uri) ~= 'string' then return end
  local file = vim.uri_to_fname(params.uri)
  vim.cmd('edit ' .. vim.fn.fnameescape(file))
  if params.selection and params.selection.start then
    vim.api.nvim_win_set_cursor(0, { params.selection.start.line + 1, params.selection.start.character or 0 })
  end
end

--- `arniko.analyse` and a notification with what it found, so a person who ran it
--- gets an answer rather than a spinner that stopped.
local function analyse(client, bufnr)
  client:request('workspace/executeCommand', { command = 'arniko.analyse', arguments = {} }, function(err, result)
    if err then
      vim.notify('Arniko: ' .. (err.message or 'the analysis did not run'), vim.log.levels.ERROR)
      return
    end
    local sentence = result and result.sentence or 'Arniko finished an analysis.'
    vim.notify(sentence, result and result.ok and vim.log.levels.INFO or vim.log.levels.ERROR)
  end, bufnr)
end

--- The evidence for the diagnostic on the cursor's line, chosen by severity.
local function evidence(client, bufnr)
  local line = vim.api.nvim_win_get_cursor(0)[1] - 1
  local chosen = nil
  for _, diagnostic in ipairs(vim.diagnostic.get(bufnr, { lnum = line })) do
    if diagnostic.source == 'arniko' and diagnostic.user_data and diagnostic.user_data.findingId then
      if chosen == nil or diagnostic.severity < chosen.severity then chosen = diagnostic end
    end
  end
  if chosen == nil then
    vim.notify('Arniko has no finding on this line.', vim.log.levels.INFO)
    return
  end
  client:request(
    'workspace/executeCommand',
    { command = 'arniko.openEvidence', arguments = { chosen.user_data.findingId } },
    function(err, result)
      if err or not result or not result.ok then
        vim.notify('Arniko could not open the evidence for this finding.', vim.log.levels.WARN)
      end
    end,
    bufnr
  )
end

--- Starts the client for one buffer, at that buffer's own project root.
---
--- `vim.lsp.start` reuses a running client with the same name and root, so a
--- buffer in a project already under analysis joins it rather than starting a
--- second scan of the same tree.
local function start_for(bufnr)
  local root = project_root(bufnr)
  if root == nil then
    vim.notify('Arniko: no project root above this file, so nothing was analysed.', vim.log.levels.DEBUG)
    return
  end
  vim.lsp.start({
    name = 'arniko',
    cmd = config.cmd or { 'arniko', 'lsp' },
    root_dir = root,
    init_options = {
      args = config.args or {},
      analyseOnSave = config.analyse_on_save ~= false,
      analysisTimeoutMs = config.analysis_timeout_ms or 600000,
    },
    on_attach = function(client, attached)
      vim.keymap.set('n', '<leader>ca', vim.lsp.buf.code_action, { buffer = attached, desc = 'Arniko: actions for this line' })
      vim.api.nvim_buf_create_user_command(attached, 'ArnikoAnalyse', function()
        analyse(client, attached)
      end, { desc = 'Run an Arniko analysis' })
      vim.api.nvim_buf_create_user_command(attached, 'ArnikoEvidence', function()
        evidence(client, attached)
      end, { desc = 'Show the evidence for the finding on this line' })
      vim.api.nvim_buf_create_user_command(attached, 'ArnikoStatus', function()
        vim.notify(last_analysis or 'Arniko has not finished an analysis of this workspace.', vim.log.levels.INFO)
      end, { desc = 'Show what the last analysis covered' })
    end,
  }, { bufnr = bufnr })
end

--- @param opts table|nil
---   cmd: string[]           the server command, default { 'arniko', 'lsp' }
---   args: string[]          extra `arniko scan` arguments
---   analyse_on_save: boolean
---   analysis_timeout_ms: number
function M.setup(opts)
  config = opts or {}

  vim.lsp.handlers['window/showDocument'] = show_document
  vim.lsp.handlers['arniko/analysis'] = function(_, params)
    last_analysis = (type(params) == 'table' and params.sentence) or nil
  end

  -- Attach to every buffer that lands in a project, including ones opened after
  -- startup. The root is resolved per buffer, at the moment the buffer is read.
  local group = vim.api.nvim_create_augroup('ArnikoLsp', { clear = true })
  vim.api.nvim_create_autocmd({ 'BufReadPost', 'BufNewFile', 'BufFilePost' }, {
    group = group,
    callback = function(event)
      if vim.bo[event.buf].buftype ~= '' then return end
      start_for(event.buf)
    end,
  })

  -- Setup usually runs from init.lua with an empty buffer, so the autocmd above
  -- has nothing to act on yet. Give the current buffer the same treatment.
  if vim.api.nvim_buf_get_name(0) ~= '' then start_for(0) end
end

return M
