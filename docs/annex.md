# Conformance annex

`arniko annex` writes one auditable document for a run. It maps the evidence the
run produced to the clauses a regulated buyer asks about: IEC 62443-4-2, the EU
Machinery Regulation and the Cyber Resilience Act. The document also carries the
run's coverage, the findings with their reachability split, the SBOM and the
resolved container digest.

The annex is an evidence mapping, not a certification. A clause marked `met`
means the evidence this run produces for it is present and complete, and no open
finding maps to it. It does not mean the requirement is satisfied.

## The command

```bash
arniko scan --format json -o scan.json
arniko sbom --format cyclonedx-json -o bom.cdx.json
arniko annex --findings scan.json --sbom bom.cdx.json \
  --image-ref arniko:ci --image-digest sha256:... \
  --output annex.md --json annex.json
```

`--findings` is required and must be an `arniko.findings/2` document. A file that
is not one fails the command instead of reading as a run with no findings.

`--sbom` takes a CycloneDX 1.6 or SPDX 2.3 document. Without it, the command
generates a CycloneDX SBOM from `--target` (default `.`). A target with no
manifest or lockfile makes the SBOM clauses `not_applicable`.

`--image-digest` takes `sha256:<64 hex>` or `sha512:<128 hex>`. Without it, the
digest is read from an image scan's target. An image scan whose target records
no digest makes the container artefact `not_evidenced`, with the reference kept.
A directory scan with no digest makes the container artefact `not_applicable`.

`--frameworks` selects `iec62443`, `machinery` and `cra` (default: all three).
`--format` selects `md` or `json` for `--output` or stdout (default: `md`).
`--json <file>` also writes the JSON annex.

| Exit code | Meaning |
| --- | --- |
| `0` | The scan completed with full coverage and the annex was written. |
| `1` | The annex was written, but coverage is incomplete or the scan did not complete. |
| `2` | Usage error: a missing or bad flag, an unknown framework, a format the command does not write, or an input file that cannot be read or is not the expected document. |

## The four clause statuses

| Status | Meaning |
| --- | --- |
| `met` | Every capability that produces evidence for the clause completed, and no open finding maps to it. |
| `not_met` | At least one open finding (state `present`, `reachable` or `exploitable`) maps to the clause. |
| `not_applicable` | The clause has no subject in this run, such as an SBOM clause when the target has no manifest. |
| `not_evidenced` | This run does not hold the evidence to decide the clause. |

`not_evidenced` covers a skipped or failed scanner and a capability that was not
requested. It also covers a mapped finding with state `unknown`, an absent or
incomplete artefact, and a process obligation no scanner observes. It is not a
finding that the clause is unmet.

## What the annex contains

- **Coverage**: every requested scanner with its status, skip reason or failure
  kind, and the per-capability outcomes.
- **Findings**: the counts by state and severity, the reachability split, and
  every finding with no mapping, with the keys the lookup tried.
- **Supply-chain artefacts**: the SBOM summary, its sources and any unresolved
  dependency, and the container reference and resolved digest. The full
  component table is an appendix at the end of the Markdown, so the clause
  tables are not buried under it; the JSON annex carries the same list.
- **Clause tables**: one table per framework, with the clause, the requirement,
  the status and the evidence pointer. Findings mapped to a clause are listed
  with their id, rule, location, severity and state. A finding's location is
  relative to the scan target when the target is an absolute path.
- **Limits**: every coverage gap and missing artefact, before the clause tables.

## The clause tables

The cited clause table is [`regulatory-mapping.md`](regulatory-mapping.md). The IEC 62443-4-2 table reuses the mapping in `src/compliance/control-mappings.ts`.
Its mapping keys are derived from that table rather than copied, so the
compliance report and the annex cannot disagree about which finding class bears
on which clause.

The Machinery Regulation table covers Annex III points 1.1.9 and 1.2.1 and the
Annex IV Part A documentation items. The Cyber Resilience Act table covers
Article 14 reporting obligations, Annex I Part I product properties and Annex I
Part II vulnerability handling requirements.

A finding clause is `met` only when every capability named for it completed and
no open finding maps to it. An artefact clause is `met` only when the artefact is
present and complete and every scanner capability it names completed. A
capability with no scanners (`sbom`) is the artefact itself. A process clause is
always `not_evidenced`, with the reason written down.

## What the annex is not

The annex is not a certification, an audit opinion or a declaration of
conformity. It does not assess the product against the clauses. A clause marked
`met` rests on the evidence this run produced, and other evidence may be needed.

A clause marked `not_evidenced` is a gap in this run's evidence. The buyer can
close it by requesting the scanner, supplying the artefact or producing the
process record.

## CI

`.github/workflows/annex.yml` runs on every push to `main` and on manual
dispatch. It builds the CLI, scans `src` with the five source scanners, writes
the SBOM, builds the container image and resolves its image id, then writes
`annex.md` and `annex.json`. Both files, the scan document and the SBOM are
uploaded as workflow artifacts.
