# 0039. Extra format streams are projections of one document

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `src/exporters/`, `src/cli.ts`, `docs/formats.md`
- **Decision owner:** Department 4 — Contract and reporting

## Context

A pipeline often needs two views of one scan: JSON for its own tooling and SARIF
for code scanning, or a table for the log and JUnit for the test report. Running
the scan twice costs twice the time and can disagree if the tree changed between
runs.

The editor formats were also missing. The peer CLI writes `emacs` and `vim`
single-line output, and a format list that stops at CSV leaves those editors
without a reader.

## Decision

`emacs` and `vim` are output formats beside the existing ones. Every format has
a `--<format>-output <file>` flag that writes that format to a file beside the
primary output, all projected from the same contract document. `--junit-xml-output`
resolves through the `junit-xml` alias. A stream with no path, an unknown stream
name and a stream on a command other than `scan` are usage errors.

## Consequences

- One scan can write every format a pipeline asks for.
- The editor formats carry the state and the suppression in the message, so
  they satisfy the same state invariant as every other machine format.
- A stream flag is recognised by its format name, so a new format gets its
  stream flag without a second list.
- The primary output and the streams cannot disagree: they render the same
  document.

## What would reverse this

A format that needs a second scan to produce, or a contract change that makes a
projection depend on state the document does not carry.
