# The energy knowledge graph

Arniko carries a graph of the open-source software energy operators, utilities
and vendors run. A finding in a repository the graph holds gains the energy role
of that project, the trust boundary it sits on and the standards it touches. It
also gains a judgement about what the finding means in that environment. A
finding in a repository the graph does not hold says so, and no role is invented
for it.

The graph is data under **CC0-1.0**. It ships as one JSON file per repository
and is read at scan time; nothing about a repository is compiled into Arniko.

## What is in it

121 records, read on 2026-11-24 at the commit each record names.

| Layer | Records |
|---|---|
| ot-control | 28 |
| grid-analysis | 27 |
| telemetry-integration | 23 |
| building-facilities | 13 |
| markets-operations | 12 |
| renewables-storage | 9 |
| metering-customer | 9 |

| Licence | Records |
|---|---|
| MIT | 27 |
| Apache-2.0 | 26 |
| BSD-3-Clause | 21 |
| GPL-3.0 | 14 |
| AGPL-3.0 | 8 |
| GPL-2.0 | 6 |
| LGPL-3.0 | 5 |
| LGPL-2.1 | 4 |
| BSD-2-Clause | 4 |
| EPL-2.0 | 3 |
| CC-BY-4.0 | 1 |
| Bespoke, no SPDX identifier | 1 |
| No licence file found | 1 |

40 of the 121 are copyleft. That is why Arniko indexes the corpus as data and
never vendors it.

Every licence was classified from the licence file's own bytes. The record keeps
the file's path and SHA-256, so a reader can re-fetch it and compare. Two records
whose licence one identifier cannot describe carry a note instead. PyPSA-Eur
uses a REUSE layout with MIT for code and CC-BY-4.0, CC-BY-SA-4.0 and CC0-1.0 for
data, and the BACnet stack ships per-component licences under `license/`.

## The record schema — `arniko.energy-repo/1`

One JSON object per repository. `src/knowledge/corpus.ts` is the validator and
`src/knowledge/types.ts` is the type. A record that fails validation is an issue
with its file name and reason, never a silent skip.

### Identity

| Field | Meaning |
|---|---|
| `schema` | `arniko.energy-repo/1`. A newer schema is refused, not read leniently. |
| `id` | `owner/name`, lower-cased, the record's key. |
| `name`, `url` | Repository name and GitHub URL. |
| `aliases` | Other remote forms the record answers to, normalised on load. |
| `head_sha` | The commit every fact below was read at. |
| `read_at` | The date it was read. |

### Classification

| Field | Allowed values |
|---|---|
| `layer` | `ot-control`, `grid-analysis`, `markets-operations`, `metering-customer`, `renewables-storage`, `building-facilities`, `telemetry-integration` |
| `role` | One sentence: what the project does in an energy workflow |
| `functions` | Capabilities as short tokens (`modbus-server`, `optimal-power-flow`, `ocpp-csms`, `interlock`) |
| `operator_use` | One sentence: what an operator runs it for |

### Concluded fields

Five fields carry `{ value, basis, source, rationale }`. `basis` is the point:

| `basis` | Means |
|---|---|
| `direct` | Read from the repository: a file census, a lockfile, a code token. |
| `documented` | The repository states it, in its README or its code. `source` names the file and the text. |
| `inferred` | A judgement from the layer, the boundary or the protocol. `rationale` says what it follows from. |
| `unknown` | The graph could not establish it. Nothing is claimed. |

A record cannot claim a basis and then give neither a source nor a rationale: the
loader rejects it.

- **`language`** — the primary language from a file-extension census at the
  recorded commit, with the counts named in `source`.
- **`operator_use`** — always `inferred`, summarised from the README and the
  protocol tokens the code carries.
- **`operator_deployed`** — three answers, and each carries what it needs. A
  `documented` (26 records) answer requires a `source`: the README line that names
  a utility, operator, ISO or adoption. A `likely` (44) answer requires a `reason`:
  the project implements a protocol an operator's stack speaks, or it sits in a
  layer whose consumers are operators. An `unknown` (51) is what a record says
  when neither holds. The loader rejects `documented` without a source and `likely`
  without a reason, so a claim that would read as hollow cannot be written.
- **`trust_boundary`** — `field-device-to-control`,
  `control-to-supervisory`, `inside-ot`, `ot-to-it`, `corporate-to-cloud`,
  `vendor-supply-chain` or `unknown`. 44 records are `documented`. The protocol the code implements establishes the
  boundary, so a Modbus implementation sits
  on the field/control link by definition, and `source` names the file that
  implements it. 77 are `inferred` from the layer and the role.
- **`failure_consequence`** — what a compromise of this component would do in an
  energy environment. Always `inferred`: a repository does not state its own
  failure consequence and this graph will not pretend otherwise.

### Evidence fields

- **`licence`** — `{ spdx, file, sha256, fetched_from, state, note }`. The `state`
  field is `verified` for 119 records, read from a licence file whose bytes were
  hashed. It is `manifest` for 1 record: no licence file sits at the
  root, so the package manifest's declaration is used. It is `none` for 1, with no licence found at all.
- **`standards`** — the standards and protocol families the code touches, each
  with the number of matches and a file the match was found in. 18 keys:
  `iec-61850`, `dnp3`, `modbus`, `opc-ua`, `iec-60870-5-104`, `iec-62351`,
  `nerc-cip`, `ieee-2030-5`, `openadr`, `ocpp`, `dlms-cosem`, `sunssf`,
  `bacnet`, `sparkplug`, `mqtt`, `opcda`, `iso-15118`, `cim-iec-61970`. 70
  records touch at least one. A token needs three or more matches in the
  repository's text files to be recorded, and the example must be a source or
  documentation file that contains it. A changelog mention is counted and never
  named as the place the project implements the standard.
- **`dependencies`** — `{ file, kind, count, sample, truncated }`, read from a
  lockfile. 28 records have one, holding 8,356 entries between them. A repository
  with no lockfile records `null`; it does not get an empty list.

## How a record was made

```bash
git clone --depth 1 https://github.com/<owner>/<name>
git rev-parse HEAD                    # head_sha
git ls-tree -r HEAD --name-only       # file census, lockfiles, licence candidates
git show HEAD:<LICENSE>               # licence text, classified and hashed
git grep -l -I -i -E '<token set>'    # standards
```

The generator scripts live in the crew drive at
`handoffs/energy-kg/build/`. They are reproducible against any commit: the
corpus commit is the recipe.

Two candidates were dropped rather than recorded as thin: `LBNL-ETA/Radiance`
holds five files and `foxbms/foxbms` eight, which makes them pointers to the real
trees rather than trees. `foxbms/foxbms-2` replaces the latter.

## What the graph does not hold

- **Head-end systems and meter data management.** These are commercial products
  with no open-source implementation an operator runs, so this layer rests on
  protocol libraries (DLMS/COSEM, OCPP) and one billing engine. That is 9
  records and it is the weakest layer in the corpus.
- **Protection coordination.** Relay settings and coordination studies are done
  in vendor tools. The corpus reaches protection through IEC 61850 libraries and
  `protection-coordination`-capable functions, not through a coordinator.
- **OpenADR implementations.** Two candidate repositories did not resolve at the
  paths checked, so OpenADR appears in the corpus only as a standard touched by
  `FlexMeasures`, not as a VEN or VTN implementation.
- **Anything private.** No operator's internal repository is in the corpus and
  none should be.

## Using it

```bash
arniko energy records --graph handoffs/energy-kg/repos
arniko energy annotate --scan scan.json --graph handoffs/energy-kg/repos --target ./checkout
```

The 121-record corpus ships inside the package at `data/energy-graph`, so the
commands work with no setup. `--graph` picks a directory for one run, and
`ARNIKO_ENERGY_GRAPH` sets one for the whole environment. Both are read before
the shipped copy. A directory named by an override that does not exist is an
error, and the command does not fall back to the shipped corpus.

The annotation exits 0 when the graph loaded, 2 when it did not, and 1 on a usage
error, including a scan document whose own `scan.status` is `failed`. Annotating
its empty finding list would print `findings: 0`, which reads as a clean scan of
an energy repository.
list would print `findings: 0`, which reads as a clean scan of an energy
repository.

## The rule table

Thirteen rules, in evaluation order, each named in the verdict (`rama/1#R5`). The table is exported as data (`RULE_TABLE` in `src/knowledge/rama.ts`). Its digest travels in every annotation document beside `rules: rama/1`, so a consumer can tell which table decided. A change to a rule's condition that leaves its id and class alone does not move that digest.

`RAMA_VERSION` is hand-maintained and has to move with any behavioural change.

The classes each rule can return, and the control set each class points at, are
in `CONTROLS_BY_CLASS`. One gap is stated rather than filled:
`regulated-data-exposure` points at NIS2 Art 23(4), the NCSC CAF A2 and
IEC 62443-4-2 CR 4.1. The clause that governs BES Cyber System Information in
North America is NERC CIP-011 R1, which this graph has not read and verified, so
the class does not cite it.

## What a run prints, and why both numbers appear

```
findings: 4383, recognised 4383, unrecognised 0
  2 with an operational class, 4356 energy-context-only (4318 of them compiled-out checks), 25 declined
```

A scan of an energy repository can produce twelve thousand findings and a handful
of judgements. Both numbers print with the reason for the difference, because a
report that shows only the judgements is a coverage claim nobody checked.

Where the declined findings went, and why:

- **CWE-703, the compiled-out check.** bandit's `assert_used` dominates a Python
  scan. Rule `rama/1#R4` classes it `energy-context-only` at low confidence and says why.
  A check that is compiled out or swallowed is a code-quality weakness in library
  code, not a security boundary. Without its own class it buried every
  other decline.
- **A weakness class Rama does not score**, e.g. `CWE-20` input validation. The
  finding says so and names the CWE.
- **A finding with no CWE at all.** Bandit publishes a CWE for most checks and
  not for a few; the adapter carries bandit's own value and leaves the rest null
  rather than guessing.

## The pilot ratio, stated plainly

Three repositories, 12,253 findings, 2 with an operational impact class. That
ratio is the finding, not a defect to hide: the corpus labels energy roles well,
and bandit on Python energy libraries mostly reports asserts. A graph that
appeared to classify everything would be the same lie as a scanner that appeared
to have run. A graph that
did not load writes a document naming that reason and marks every finding
unannotated; it never prints an empty, clean-looking list.
