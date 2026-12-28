# Data licences

Arniko ships two knowledge graphs and one advisory snapshot as data. All three
are separate works from the program and none is covered by the
`Apache-2.0 OR MPL-2.0` licence that governs the code. The graphs are published
under **CC0-1.0**; the advisory snapshot is a redistribution of third-party
records under their own licences.

| Directory | Contents | Licence | Provenance |
|---|---|---|---|
| `data/banking-graph/` | 114 repository records, `arniko.banking-repo/1` | CC0-1.0 | `handoffs/banking-kg/PROVENANCE.md` on the crew drive |
| `data/energy-graph/` | 121 repository records, `arniko.energy-repo/1` | CC0-1.0 | `handoffs/energy-kg/PROVENANCE.md` on the crew drive |
| `data/advisories/` | OSV advisory snapshot, `arniko-advisories.sqlite.br` | CC-BY-4.0, CC0-1.0, Apache-2.0 and MIT per feed | OSV per-ecosystem archives; `NOTICE` lists each feed |

## The advisory snapshot

`data/advisories/arniko-advisories.sqlite.br` is a Brotli-compressed SQLite
database built by `scripts/build-advisory-snapshot.ts` from the OSV archives of
seven ecosystems: npm, PyPI, Go, crates.io, Maven, RubyGems and Packagist. The
records are not Arniko's work. Each feed's licence and attribution is recorded
in the database's `source` table and in `NOTICE`.

The snapshot carries advisory identifiers, summaries, severities, affected
ranges and version lists, aliases and reference URLs. It carries no personal
data. Anyone redistributing the snapshot or a database built from the same
feeds carries the attribution obligations listed in `NOTICE`.

## Why data and code are licensed apart

A record describes somebody else's repository: its name, its licence file, a
file-extension census, the protocol tokens its code contains. That is a set of
facts about public repositories, compiled by us. The graphs are CC0 so a reader
can copy, correct or re-publish them without asking, which is also the condition
under which a customer's auditor will accept them as evidence.

The code that reads the graphs stays under its own licence. A finding that uses
a graph record never embeds the record's text in a way that would make the
output a derivative work of the code.

## What is inside the graphs

- **Facts read from the repository at a named commit**: identity, `head_sha`, the
  licence file's path and SHA-256, the file census, token counts and the files
  they were counted in.
- **Judgements we made**: the trust boundary where no protocol established it,
  the operator-deployed flag, the operator-use sentence and the failure
  consequence. Each of those four carries a `basis` field saying which of the two
  it is, and an `inferred` value is never presented as a measurement. Two
  fields are plain strings rather than objects: the `layer` and the `role`
  sentence. Read a `basis` where there is one, and treat `layer` and `role` as
  the reviewer's classification.
- **Nothing copied from a standard.** Control clauses name an identifier and
  paraphrase it. No PCI DSS, Swift, AICPA or ISO 20022 text is reproduced.

The corpora contain no personal data, no operator's private repository and no
customer information.

## Third-party notices

The records name other projects and their licences. Those licences bind anyone
who copies those projects' code, not this data. `NOTICE` lists the third-party
components the program itself uses.

## Reporting a correction

A record that misstates a repository is a defect. Open an issue with the record
id and the file the claim should have been read from; the fix is a regenerated
record with the commit it was read at, not an edit to the sentence alone.
