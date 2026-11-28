# 0017. An editor shows what the analysis saw, or says it did not see

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/lsp/`, `src/cli.ts`, `editors/`, `docs/lsp.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

An editor surface has no room for a coverage line. A findings list in a panel and
a gutter icon are the whole of the medium. So a scan that completed six of seven
scanners draws the same picture as one that completed all seven: the same
findings, in the same colours. That is the false-clean class this repository has
already shipped five times, arrived at by layout rather than by a parser.

The existing guard, `src/scanners/execution.ts`, decides what an adapter's output
means. It says nothing about a surface that renders the result.

Two facts constrain the design. `arniko scan --format json -o <path>` writes the
contract document even when no scanner completed, with `scan.status` set to
`failed` and `scan.error` naming the cause. That was measured: `--tools opengrep`
on a machine without opengrep exits 1 and still writes the document. The editor
therefore cannot use the exit code as its signal.

And `checkedNothing` in `src/cliOutcome.ts` is already the rule that decides
whether a run may speak about findings at all. The editor must read the same rule
rather than invent a second one.

Editor diagnostics also describe an older text than the one on screen. A scan
reads files on disk; an editor buffer holds unsaved edits; the protocol has no
way to attach a diagnostic to a document version that has passed. Semgrep's
language server and Trivy's IDE integrations both publish against the saved
tree and say nothing about it, which is a stale claim presented as a current one.

## Decision

The language server in `src/lsp/` publishes one diagnostic per finding and
carries the finding's state in the message, never only its severity. It treats a
run that checked nothing as an error, not as silence. When `checkedNothing` holds,
or `scan.status` is `failed`, or any requested scanner failed or was skipped,
every open document receives a coverage diagnostic whose text is
`coverageLine(document)`. The same sentence goes to `window/showMessage`.

An analysis that could not be read at all publishes an error naming that cause,
and never publishes an empty set. That covers no document written, an empty file,
unparseable JSON, the wrong contract identifier, and a document with no findings
array.
A document whose buffer has unsaved edits keeps its findings and gains a warning
that the positions are from the analysis of the saved file, with the analysis
time named.

Adoption note, per the crew's rule: the LSP framing is hand-written, as
`src/mcp/server.ts` is, because the surface is six methods. The
`vscode-languageserver-node` package is MIT and was admissible; it was not taken.
The editor clients carry no dependency beyond the host editor's own API.

## Consequences

- Allowed: a surface that shows `unreachable`, `unknown` and suppressed findings,
  because a hidden finding is a finding removed by a rendering choice.
- Allowed: one coverage diagnostic per open document per run. It is repeated
  text; the repetition is the price of an honest medium.
- Forbidden: publishing an empty diagnostic set for a run that did not complete,
  and clearing a file's diagnostics because a later analysis failed.
- Forbidden: promoting a finding to `exploitable` on anything but a `proven`
  record from `arniko verify`.
- Forbidden: editing a diagnostic's range from buffer text the server has not
  analysed. The editor's own line mapping is the only thing that may move it.
- Cost: every save can trigger a full scan. The server bounds this with one
  analysis at a time, and `docs/lsp.md` states the setting that turns it off.

## What would reverse this

If the contract grew a field for the surface's own summary, the editor could render
it in a panel the person keeps open rather than as a toast. The coverage diagnostic
could then become information instead of a warning. The rule
that a failed run never reads as clean stays.
