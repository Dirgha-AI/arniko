# `src/lsp/`

## Purpose

The language server behind `arniko lsp`. It runs one `arniko scan`, reads the
contract document the scan wrote, and publishes each finding to an editor as a
diagnostic whose message carries the finding's state. It also publishes what the
run did not analyse, because an editor has no coverage line and a green panel is
otherwise indistinguishable from a scan that never happened.

One server serves every editor. `editors/vscode/` and `editors/neovim/` are
clients of this module and hold no logic about findings.

## Invariants

- **A run that checked nothing is an error on every open file.** The rule is
  `checkedNothing` from `../../cliOutcome.ts`, imported rather than copied. A
  skipped scanner, a failed scanner, `scan.status: failed`, or a finding the
  editor cannot place all narrow the surface, and the narrowing is a sentence in a
  diagnostic rather than a line nobody reads.
- **An unreadable analysis is never an empty result.** `readAnalysisDocument`
  names nine ways a document can fail to exist. `failureDiagnostics` publishes one
  error per open file for all of them. There is no path through this module that
  publishes an empty set for a run that did not finish.
- **Nothing is hidden by its state.** `unreachable`, `unknown`, `not_applicable`
  and a suppressed finding all reach the client, quieter and present.
- **A position is a claim about the saved file.** An open buffer with edits the
  analysis has not seen keeps its findings and gains a warning naming the analysis
  time. A diagnostic's range is never moved to follow text the server has not
  parsed.
- **`exploitable` comes from a record, not from an exit code.** `proof.ts` applies
  `stateForRecord` from `src/verify/state.ts` to the record `arniko verify` printed.
  A record it cannot read is `inconclusive` with the reason said out loud.
- **The edge is the project root, never the buffer.** A scan of one file cannot
  answer a question about a route through it. `docs/lsp.md` states this and the
  Neovim module anchors on `vim.fs.root`.

## Tests

```bash
pnpm build && pnpm vitest run tests/lsp
```

`tests/lsp/e2e.test.ts` runs the built binary and `editors/vscode/lspClient.js`
against `tests/fixtures/lsp-workspace/`. It needs `pnpm build` first.
`tests/lsp/neovim.test.ts` skips when no Neovim binary is present; set `NVIM_BIN`
to include it. `tests/lsp/manifests.test.ts` fails when either client names a
command the server does not answer.

The suite must fail if a broken run starts reading as a clean one. Its refusal
cases are the ones to keep: `analysis.test.ts` for the eight document failures,
`server.test.ts` for a failure outliving the previous findings, `e2e.test.ts` for
the same two through a real process.

## Owner

Department 4 — Contract and reporting.

## Never

- Never publish diagnostics from a scan the server has not read to the end.
- Never add a second scan path. The editor runs the same command a pipeline runs,
  so two surfaces cannot disagree about a tree.
- Never build a message without `assertPresentable` where the finding's own text
  enters it, and never speak the word "clean".
- Never write to stdout from this module. stdout is the protocol channel, and
  `src/cli.ts` redirects every other write before loading this code.
- Never offer a code action the server cannot complete. A proof action appears
  only for a CWE the verifier has a template for.
