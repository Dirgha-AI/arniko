# 0020. An adapter reads a machine format, and a parse it cannot finish is a failed read

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/scanners/`, `src/secrets/`, `docs/secrets.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

Record [0002](0002-failed-analysis-is-never-clean.md) settles the outcome: a failed analysis is never reported as a clean one. It does not say what makes a read fail. Three adapters shipped a clean result from a run that had not worked. Opengrep, betterleaks and bearer each turned empty stdout, an unparsed document or a missing report file into zero findings and exit 0.

The class reappears wherever an adapter reads a subprocess's output as text.

The history scanner in `src/secrets/history.ts` had the same choice in front of
it. gitleaks v8 (MIT, `sources/git.go`) walks history by running
`git log -p -U0 --full-history --all` and parsing the unified-diff stream. The
alternative is to ask git for its object listing, `rev-list --objects --all`, and
read contents through `cat-file --batch`, whose frame is a header line carrying a
byte count.

A diff parser has to decide where one file's patch ends and the next begins. It has to read a binary notice, and to tell whether a rename with an empty body is a deletion. It has to decide what to do with output that stops mid-hunk. Every one of those decisions is a place where a truncated stream reads as a shorter history rather than as a failure.

A byte-count frame has one decision: whether the bytes arrived.

## Decision

An adapter reads a format whose framing the upstream tool guarantees, and treats
a frame it cannot complete as a failed read of the whole input. The adapter reads the machine format, even when the text stream is
easier to start with.

- Git is read through `rev-list --objects --all` and `cat-file --batch`, never
  through a patch stream.
- Every entry of a `--batch` response ends in bytes or in a recorded failure.
  There is no third state, and a batch that stops early names what it did not
  read.
- A non-zero exit is an error with the tool's own message attached. An adapter
  that cannot distinguish "no findings" from "no output" is not finished.
- A tool with no machine format still has an exit code and a report file. A
  report file that never arrived is a failure, not an empty list.

## Consequences

- Reading git means owning the framing: `history.ts` parses a header of
  `<oid> <type> <size>`, and the size is what ends an entry, so a blob full of
  newlines cannot truncate one.
- An adapter that adopts a text stream owes a test for a truncated stream. Where
  the tool offers no better format, that test is the only protection.
- The cost is a few lines of framing code per adapter, paid once, against a class
  of defect that has shipped here three times.
- A refusal is now a first-class result: `failed` with the reason, or a `skipped`
  entry naming what was not read. Both are visible in the document.

## What would reverse this

A tool that emits only a human text stream, with no exit-code discipline and no
machine mode. Its output would not be truncatable mid-record, because it writes
one line per record that the adapter can validate independently. Even then the
record stands for everything else.
