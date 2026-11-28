# The banking knowledge graph

Arniko carries a graph of the open-source software banks, payment providers,
exchanges and fintech vendors run. A finding in a repository the graph holds
gains the project's role in a bank's estate, the layer it runs in, and the link
it sits on. It also gains the standards it touches.

A finding in a repository the graph holds also gains a judgement about what the
finding means there. A finding in a repository the graph does not hold says so,
and no role is invented for it.

The graph is data under **CC0-1.0**. It ships as one JSON file per repository
and is read at scan time; nothing about a repository is compiled into Arniko.

## What is in it

114 records, read on 2026-11-24 at the commit each record names.

| Layer | Records |
|---|---|
| payments-rails | 27 |
| trading-markets | 25 |
| core-banking | 17 |
| risk-and-compliance | 16 |
| financial-messaging | 13 |
| card-issuing | 8 |
| open-banking | 8 |

| Boundary | Records |
|---|---|
| authorisation-path | 26 |
| market-connectivity | 25 |
| core-ledger | 16 |
| inside-bank | 16 |
| interbank-messaging | 13 |
| cardholder-data-environment | 9 |
| open-banking-edge | 8 |
| clearing-and-settlement | 1 |

| Licence | Records |
|---|---|
| Apache-2.0 | 45 |
| MIT | 33 |
| BSD-3-Clause | 7 |
| GPL-3.0 | 6 |
| BSD-2-Clause | 4 |
| LGPL-2.1 | 3 |
| No licence file, or none this build identified | 3 |
| CC0-1.0 | 2 |
| CC-BY-4.0 | 2 |
| GPL-2.0 | 2 |
| BUSL-1.1 | 2 |
| LGPL-3.0 | 2 |
| Elastic-2.0 | 1 |
| AGPL-3.0 | 1 |
| Unlicense | 1 |

14 of the 114 are copyleft. That is why Arniko indexes the corpus as data and
never vendors it.

Every licence was classified from the licence file's own bytes. The record keeps
the file's path and SHA-256, so a reader can re-fetch it and compare.

## The record schema — `arniko.banking-repo/1`

One JSON object per repository. `src/knowledge/corpus.ts` is the validator and
`src/knowledge/sector.ts` holds the banking vocabulary. A record that fails
validation is an issue with its file name and reason, never a silent skip.

The shape is the energy graph's shape, field for field. What differs is the
vocabulary a record may use, and the loader checks it against the sector the
caller asked for. An energy layer in a banking graph is refused, not read with
banking meanings attached.

### Identity

| Field | Meaning |
|---|---|
| `schema` | `arniko.banking-repo/1`. A newer schema, or another sector's, is refused. |
| `sector` | `banking`. A record whose sector disagrees with the graph is refused. |
| `id` | `owner/name`, lower-cased, the record's key. |
| `name`, `url` | Repository name and URL. |
| `aliases` | Other remote forms the record answers to, normalised on load. |
| `head_sha` | The commit every fact below was read at. |
| `read_at` | The date it was read. |

### Classification

| Field | Allowed values |
|---|---|
| `layer` | `payments-rails`, `core-banking`, `card-issuing`, `trading-markets`, `financial-messaging`, `open-banking`, `risk-and-compliance` |
| `role` | One sentence: what the project does in a bank's estate |
| `functions` | The standards or capabilities the code carries (`iso-20022`, `fix-protocol`, `ledger`) |
| `operator_use` | One sentence: what a bank runs it for |

### Concluded fields

Five fields carry `{ value, basis, source, rationale }`. `basis` is the point:

| `basis` | Means |
|---|---|
| `direct` | Read from the repository: a file census, a lockfile, a code token. |
| `documented` | The repository states it, and `source` names the file and the text. |
| `inferred` | A judgement from the layer or the boundary, and `rationale` says what it follows from. |
| `unknown` | The graph could not establish it. Nothing is claimed. |

A record cannot claim a basis and then give neither a source nor a rationale: the
loader rejects it. Nor can a field say `unknown` and name a value.

- **`language`** — the primary language from a file-extension census at the
  recorded commit, with the counts named in `source`.
- **`operator_use`** — always `inferred`, from the layer and the protocol tokens
  the code carries.
- **`operator_deployed`** — `documented` (22 records) when the README names a
  bank, payment provider, exchange, regulator or production deployment, with
  that line quoted. It is `likely` (62) when the boundary puts it in an
  institution's stack and the README names no deployment, with that reason
  written in. It is `unknown` (30) when neither holds.
- **`trust_boundary`** — one of `cardholder-data-environment`,
  `authorisation-path`, `clearing-and-settlement`, `core-ledger`,
  `market-connectivity`, `interbank-messaging`, `open-banking-edge`,
  `inside-bank`, `vendor-supply-chain`, `unknown`. 8 are `documented`: a
  protocol token in a **source file** establishes the link, and `source` names
  that file and the count of matches in it. 106 are `inferred` from the layer.

  Every documented claim was checked against the bytes it names. `verify.py`
  fetches the file at the record's own commit and re-counts the token with a
  strict, case-sensitive pattern. It does that after blanking comment lines and
  refusing test files, IDE configuration, suppression lists and documentation.

  A file with fewer than two matches is not evidence: the record falls back to
  `inferred`, and its rationale names the file and the count. Eight claims
  survive that pass. The rest are honest inferences, and the rule table treats
  them as evidence that caps confidence at medium rather than as fact.
- **`failure_consequence`** — what a compromise of this component would do in a
  bank. Always `inferred`: a repository does not state its own failure
  consequence and this graph will not pretend otherwise.

### Evidence fields

- **`licence`** — `{ spdx, file, sha256, fetched_from, state, note }`. `state` is
  `verified` (read from a licence file whose bytes were hashed), `manifest`, or
  `none`.
- **`standards`** — the regimes and message formats the code touches, each with
  the number of matches in the repository and the file the match was found in.
  The token set is 26 keys, and 21 of them occur in at least one record. The
  commonest are `sepa` (36), `emv` (17), `emv-3ds` (16), `fedwire` (15),
  `ofac-sanctions` (14), `nacha-ach` (14), `hsm-pkcs11` (13), `rtgs` (11). The
  remaining thirteen are
  `obie` (9), `fdx` (8), `iso-8583` (8), `psd2` (7), `pci-dss` (6), `isda-cdm`
  (6), `fapi` (6), `xbrl` (5), `iso-20022` (5), `fix-protocol` (5), `emir` (3),
  `swift-mt` (3), `mifid` (2). A token needs three or more matches in a source,
  schema or documentation file to be recorded. The set also holds `swift-csp`,
  `soc-2`, `basel` and `iso-27001`, which match no record; the regimes are still
  cited by the controls a class points at.
- **`dependencies`** — `{ file, kind, count, sample, truncated }`, read from a
  lockfile. 39 records have one, holding 10,187 entries. A repository with no
  lockfile records `null`; it does not get an empty list.

## Brama, the decision layer

`src/knowledge/banking-rules.ts`. The rule set is `brama/1`. Its inputs are a
finding, the record for the repository it was found in, and that record's labels.
Its outputs are one class from a closed set, a confidence derived by a stated
rule, and the evidence each verdict rests on.

| Class | What it says |
|---|---|
| `payment-authorisation-integrity` | the weakness can change, replay or bypass an authorisation |
| `clearing-and-settlement-integrity` | the weakness can change what settles or what reconciles |
| `cardholder-data-exposure` | the weakness reaches card data the PCI standard protects |
| `core-ledger-integrity` | the weakness can write or reverse a posting |
| `market-order-integrity` | the weakness can place, amend or suppress an order |
| `interbank-message-integrity` | the weakness can change a message a counterparty acts on |
| `open-banking-consent-bypass` | the weakness can reach data beyond the consent given |
| `sanctions-screening-integrity` | the weakness can let a payment clear that a control should stop |
| `customer-data-exposure` | account or payment data leaves the institution |
| `financial-service-availability` | payments or postings stop for as long as the component is down |
| `supply-chain-into-payments` | the weakness reaches the bank through its build |
| `banking-context-only` | the graph knows the repository and nothing operational follows |

Confidence follows the evidence, not the severity. High needs a finding state
that required execution (`reachable` or `exploitable`) and record fields that
were read rather than inferred. An inferred field caps at medium, an unknown one
at low, and a deployment the graph can only call `likely` caps at medium.

Each class points at control clauses. Every clause carries the instrument's own
URL:

| Instrument | Clauses | Source |
|---|---|---|
| PCI DSS v4.0.1 | 6.2.4, 6.3.2, 6.4.1, 4.2.1, 3.5.1.2, 11.3.1, 12.10.1 | PCI SSC document library |
| Swift CSP | the three objectives Swift publishes: secure your environment, know and limit access, detect and respond | swift.com |
| SOC 2 (2017 TSC) | CC6.1, CC6.6, CC6.8, CC7.1, CC7.2, CC8.1, A1.2 | AICPA |
| ISO 20022 | pacs.008, pacs.009, camt.053/054, pain.001 | iso20022.org |
| Open banking | OBIE Read/Write v4.0.0, FAPI 2.0, FDX API, PSD2 Art 97 | the schemes' own pages |

The Swift framework document requires a login, so the module cites the objectives
Swift publishes publicly rather than a control number no reader could check. The
PCI, Swift and AICPA sources are the documents' home pages, not pages that print
the clause. PCI SSC's library and AICPA's download page index the document, and
several of these hosts refuse an anonymous automated fetch. The reference text
and the identifier are what a reader checks; the URL is where the document lives.

## How a record was made

```bash
git clone --depth 1 https://github.com/<owner>/<name>
git rev-parse HEAD                    # head_sha
git ls-tree -r HEAD --name-only       # file census, lockfiles, licence candidates
git show HEAD:<LICENSE>               # licence text, classified and hashed
git grep -H -o -i -E '<token set>'    # standards, counted per file
```

The generator scripts live in the crew drive at `handoffs/banking-kg/build/`.
The corpus commit is the recipe: a re-clone at that commit reproduces the licence
hash, the file census and the token counts.

## What the graph does not hold

- **Card scheme internals.** Visa and Mastercard specification documents are not
  public. The card layer rests on open EMV tooling, PKCS#11 libraries and payment
  SDKs, which is 8 records and the thinnest layer here.
- **Host-to-host banking integrations.** Corporate cash-management links are
  built per bank and are not open source.
- **Berlin Group, FDX and ReBIT specifications as controls.** Berlin Group's
  repository is not mirrored on this build's clone path, and the FDX and ReBIT
  specifications do not ship as repositories here. The open banking class
  therefore cites OBIE, FAPI 2.0 and PSD2. The absence is named, not filled in.
- **Anything private.** No bank's internal repository is in the corpus and none
  should be.

## Using it

```bash
arniko banking records  --graph handoffs/banking-kg/repos
arniko banking annotate --scan scan.json --graph handoffs/banking-kg/repos --target ./checkout
```

The 114-record corpus ships inside the package at `data/banking-graph`, so the
commands work with no setup. `--graph` picks a directory for one run and
`ARNIKO_BANKING_GRAPH` sets one for the whole environment; both are read before
the shipped copy. A directory named by an override that does not exist is an error. The command
does not fall back to the shipped corpus, because a reader who pointed at their
own graph needs to know it did not load.

The annotation exits 0 when every finding was annotated, 2 when the graph did not load, and 1 on a usage
error. A graph that did not load writes a document naming that reason and marks
every finding with it; it never prints an empty, clean-looking list. A repository
the graph loaded and does not hold is `unrecognised`, which is a different fact
and reads differently in the document.
