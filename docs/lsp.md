# The editor surface

`arniko lsp` serves findings to an editor over the Language Server Protocol on
stdin and stdout. It runs one analysis and projects the contract document into
diagnostics. Nothing about a finding is decided here: the state, the evidence and
the coverage all come from the document the scan wrote.

One server serves every editor. Peer language servers do the same, for the same
reason: one codebase for every IDE. `editors/vscode/` is a manifest and a thin
client; `editors/neovim/` is one Lua module. Neither holds a second opinion about
what a finding means.

## What the editor shows

One diagnostic per finding, in the file and on the line the finding names. The
message leads with the state, then the severity, then the confidence, because a
severity alone cannot say whether the graph looked:

```
Reachable, high severity, high confidence: SQL injection — opengrep (arniko.sql-injection).
```

Severity is chosen from the state and the finding's own severity. `exploitable`
and `reachable` reach at least a warning. `unreachable` and `unknown` never drop
below information, and `not_applicable` is a hint.

A suppressed finding stays visible as a hint with the reason it was suppressed. The
document keeps it, and a count a person reads must match the count that was found.

Beside the findings, three kinds of note:

| Code | When | Severity |
|---|---|---|
| `arniko/coverage` | the run was narrowed or did not complete | error when it did not complete, warning otherwise |
| `arniko/not-analysed` | the code analysis could not read a file | warning, or information when the language is not modelled |
| `arniko/stale-positions` | the buffer has edits the analysis has not seen | warning |
| `arniko/not-analysed-yet` | no analysis has finished | information |
| `arniko/analysis-failed` | the analysis ran and its result could not be read | error |

## Code actions

Every finding offers "show the evidence". The server writes a markdown document
to `.arniko/lsp/evidence/<finding id>.md` and asks the client to open it. The
document names the state's required support, the path with each hop, and the
scanner. It also names the rule and its licence, any suppression, any proof, and
the coverage denominators of the run that produced it.

A finding with a CWE the verifier has a template for also offers "run a proof".
That runs `arniko verify --finding <file>:<line> --cwe <cwe>` and reads the record.
Only `proven` changes the state, to `exploitable`. `not-reproducible` and
`inconclusive` leave the finding where the scan put it, and the message says which
of the two it was.

`inconclusive` means the check did not run, and proof needs a container runtime.

A finding with a recorded path offers "open the sink", which asks the client to
open the last hop.

Hover on a diagnostic gives the same verdict with the coverage line beside it. It
is the shortest route to "what does this mean and what did it not look at". In
Neovim that is `K`. In VS Code the extension registers a hover provider, because
the editor's own hover shows the diagnostic text and nothing more.

A proof lasts as long as the analysis it was run against. The next analysis drops
it. A finding id is stable across runs, and an `exploitable` from an earlier tree
must not stand over a finding the current scan calls `present`.

## What the editor cannot see

This is the part to read before trusting a gutter icon.

**The coverage sentence is one diagnostic, not a panel.** A run that completed
three of seven scanners says so on every open file. There is no denominator in the
margin next to a finding. A peer scanner's extension offers a minimum-severity filter and a "fixed only" filter.

Arniko offers neither. A filter in the view removes a finding as surely as a filter
in an adapter, and the count on screen would stop matching the count that was
found.

**A finding with no file and no line has no place.** A package advisory, an image
layer, a secret in a manifest: the editor has nowhere to draw it. `coverage` counts
those findings and the coverage sentence names the number. They are in the scan
document and in `arniko scan` output, and they are not in the editor.

**Reachability is the graph's answer, not the scanner's.** A file a scanner read
can still be outside the graph. The code analysis diagnostic says "no code path
through it is recorded", which is narrower than "nothing is wrong here".

**Positions describe the saved file.** An analysis reads the tree on disk. Unsaved
edits move every line below them, and the protocol has no way to attach a claim to
a version that has passed.

The server keeps the findings and adds a warning naming the analysis time. It does
not chase the edits, because it has not analysed them.

**A file edited since the scan is judged by stale evidence.** The language server
projects a document a separate scan produced, so every finding on screen is about
the tree as it stood when that scan started. A save re-runs it when
`arniko.analyseOnSave` is on.

When it is off, or when the save failed, run
`Arniko: analyse this workspace` from the command palette or `:ArnikoAnalyse` in
Neovim, and read the coverage diagnostic until it clears. The warning on the file
says which of the two happened and tells you to re-run; do not read a finding as
current because the icon is still there.

**A graph that was never asked makes no claim per file.** `arniko scan` runs the
code graph only when a finding carries a file and a line. When it does not run,
`coverage.analysis.graph.status` is `idle` and no file is marked unanalysed. The
`arniko/analysis` notification carries that status, so a client can show it.

A per-file "not analysed" note there would be the server inventing a narrowing.

**The editor cannot accept a finding.** A baseline entry needs a reason and a date,
and `arniko` records both with the entry. There is no dismiss action, because a
dismissal without a record is exactly the silence this product refuses.

**Hints are quiet, and some editors hide them.** `unreachable`, `not_applicable`
and suppressed findings are published at hint or information level. Neovim shows
all four severities by default. VS Code shows hints in the Problems panel only
when the filter allows it.

Raise the floor in `vim.diagnostic.config` if quiet is too quiet, and never read an
empty panel as an empty result.

**One analysis at a time.** A save during a run queues one more. Two scans writing
one result is how an editor shows a mix of two trees, so a queued run waits.

**One workspace folder.** A multi-root window is analysed at its first folder. The
coverage sentence says how many folders were left out, so an empty panel for the
second folder carries its reason. Neither client falls back to the directory the
editor was started in.

**A full scan per save is expensive.** `arniko.analyseOnSave` turns it off; the
command palette and `:ArnikoAnalyse` still run one on demand. Narrow the scanners
with `arniko.args` and the coverage diagnostic will name what you left out.

**Nothing else in the product is here.** No tests, no SBOM, no VEX, no baseline
write. The editor is a view of one scan.

## Installing it

VS Code: open `editors/vscode/` as the extension folder, or copy it into your
extensions directory and reload the window. Set `arniko.command` to
`["/usr/local/bin/arniko", "lsp"]` when `arniko` is not on the editor's `PATH`.

Neovim:

```lua
vim.opt.rtp:append('/path/to/arniko/editors/neovim')
require('arniko').setup()
```

The module adds `:ArnikoAnalyse`, `:ArnikoStatus` and `:ArnikoEvidence`, and maps
`<leader>ca` to Neovim's own code-action handler in an Arniko buffer.

## The protocol surface

Implemented: `initialize`, `initialized`, `shutdown`, `exit`,
`textDocument/didOpen`, `didChange`, `didSave`, `didClose`,
`textDocument/publishDiagnostics`, `textDocument/codeAction`, `textDocument/hover`,
and `workspace/executeCommand`. Three notifications of our own are also
implemented: `arniko/analysis`, `arniko/proof`, and `window/showDocument`.

Three deviations, each deliberate:

- `documentChanges` are not used. Text is synced whole, so the server never has to
  reconstruct a buffer it has not parsed.
- `window/showDocument` is sent as a notification, not a request. A stock client
  that does not implement it must not be left holding a request id it will never
  answer. Clients that do implement it handle the notification.
- The analysis is not incremental. It is `arniko scan` over the workspace root,
  which is the command a pipeline runs. A second scoping path would be a second
  answer to the same question.

## Tests

`tests/lsp/` holds the suite. `tests/fixtures/lsp-workspace/` is the tree it
scans; the credential the tests look for is assembled at run time, so the
repository commits no key.

The cases that matter are the failures. A missing analysis command must arrive as
an error on the open file. A run where no scanner completed must arrive as an
error with its denominator. A document that does not parse must not arrive as an
empty result.

Those three run against the built binary in `tests/lsp/e2e.test.ts`, and
`tests/lsp/neovim.test.ts` drives a real Neovim through the shipped Lua module when
one is installed.
