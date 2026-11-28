# Editors

Two clients for one server. `arniko lsp` decides what a finding means; these
clients draw it.

| Editor | What ships | Tested by |
|---|---|---|
| VS Code | `vscode/package.json` (the manifest), `vscode/extension.js`, and `vscode/lspClient.js`, a dependency-free LSP client | `tests/lsp/manifests.test.ts` reads the manifest; `tests/lsp/e2e.test.ts` runs `vscode/lspClient.js` against the built binary |
| Neovim | `neovim/lua/arniko.lua`, a plugin module with no dependencies | `tests/lsp/neovim.test.ts` drives a real Neovim when one is installed |

`docs/lsp.md` says what each surface shows and what neither can see.

## VS Code

1. Copy `editors/vscode/` somewhere stable.
2. `code --install-extension /path/to/vscode` packages and installs it, or run the
   folder as an extension in a development window.
3. If `arniko` is not on the editor's `PATH`, set `arniko.command` to
   `["/usr/local/bin/arniko", "lsp"]`.

Settings: `arniko.command`, `arniko.args`, `arniko.analyseOnSave`,
`arniko.analysisTimeoutSeconds`.

Commands: `Arniko: analyse this workspace`, `Arniko: show the actions for this
line` (also in the editor context menu), `Arniko: show what the last analysis
covered`.

The extension carries no npm dependency beyond the `vscode` module, so the folder
installs as it is. It speaks the protocol directly through `lspClient.js`, which
is the same code `tests/lsp/e2e.test.ts` drives.

## Neovim

```lua
vim.opt.rtp:append('/path/to/arniko/editors/neovim')
require('arniko').setup({
  -- cmd = { 'arniko', 'lsp' },        -- the default
  -- args = { '--tools', 'opengrep' }, -- extra scan arguments
  -- analyse_on_save = true,
})
```

Commands, created per buffer: `:ArnikoAnalyse`, `:ArnikoStatus`,
`:ArnikoEvidence`. `<leader>ca` opens the actions for the line through Neovim's own
handler.

`window/showDocument` is sent as a notification so a client without a handler is
not left holding a request id. The module registers a handler for it, which opens
the evidence file in the current window.

## Why the clients are this small

Everything about a finding is decided in `src/lsp/`. A client that re-derived a
state, or re-worded a message, would be the second opinion this product exists to
avoid. The clients map protocol messages onto editor objects and nothing else.
