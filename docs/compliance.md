# Compliance control mapping

Arniko maps a finding to the audited control that expects that class of weakness
to be prevented or detected. The map is a review aid. It is not a certification,
and nothing in Arniko reports a compliance status.

## The frameworks

| Key | Framework | Identifier a row carries |
|---|---|---|
| `soc2` | SOC 2, Trust Services Criteria 2017 | `CC7.1` |
| `iso27001` | ISO/IEC 27001:2022, Annex A | `A.8.28` |
| `pci-dss` | PCI DSS 4.0.1 | `6.2.4` |
| `nis2` | NIS2 Directive (EU) 2022/2555, Article 21 | `Art.21(2)(e)` |
| `iec62443` | IEC 62443-4-2:2019, and 4-1 clause 9 | `62443-4-2 CR 3.5` |
| `nist800-53` | NIST SP 800-53 Rev. 5 | `SI-10` |

Every row names a clause, not a family. A supplier's evidence pack asks for a
component requirement per finding, so `62443-4-2 CR 3.5` is usable and "IEC
62443" is not.

The NIS2 and IEC 62443 clause text and source URLs live in
`src/knowledge/controls.ts`, the table the energy annotation already cites. The
report reads them from there through `clauseFor` rather than repeating the
wording, so a correction lands once. A test holds the two identifier lists equal,
in both directions: no clause without a finding class, and no class without a
clause.

## How a finding is matched

The lookup reads four fields in order: the CWE, the rule id, the finding's
category, and the scanner id. The first one with an entry decides.

A category entry exists because a scanner can report several classes under one
tool id. Trivy reports vulnerabilities, secrets and misconfigurations, so its
findings map by class. A tool entry is used only where every finding from that
scanner belongs to one class.

The lookup does not fall back to a neighbouring CWE, to the first entry in the
table, or to a default control. A finding with no entry is unmapped, and the
report says so.

A scanner whose findings span several classes gets no tool entry. Garak is the
case today: its probes reach input validation, information disclosure and model
behaviour, and one clause per finding would be a claim the finding does not
support. Those findings carry no CWE, so they report as unmapped until a class
or a rule entry places them.

## Reading the table

`src/compliance/control-mappings.ts` holds the entries. An entry is one key, one
rationale sentence, and the controls for each framework.

```ts
{
  key: 'CWE-89',
  kind: 'cwe',
  controls: {
    soc2: ['CC7.1', 'CC8.1'],
    iso27001: ['A.8.28', 'A.8.26'],
    'pci-dss': ['6.2.4', '6.4.1'],
    nis2: ['Art.21(2)(e)'],
    iec62443: ['62443-4-2 CR 3.5'],
    'nist800-53': ['SI-10'],
  },
  rationale: 'SQL injection is the canonical injection class PCI DSS 6.2.4 names, and an application-security requirement under ISO A.8.26.',
}
```

`tests/compliance/control-mappings.test.ts` holds every identifier to the format
of its framework. A NIS2 row that reads `21(2)(e)` without the `Art.` prefix
fails there, and so does a 62443 row without the part number.

## Exporting the auditor document

`arniko compliance` reads one contract document and writes the report.

```bash
arniko scan --tools opengrep,betterleaks,trivy --format json -o scan.json
arniko compliance --findings scan.json -o compliance.md
arniko compliance --findings scan.json --frameworks nis2,iec62443 --format json
```

The Markdown report carries the scan identity, the coverage, the unmapped
findings, and one section per framework. The JSON report carries the same
counts with the full finding records.

## What the mapping is not

The mapping points at a control that expects evidence. It does not prove the
control is satisfied. A control can be met by a policy, a training record or a
configuration baseline that no scan sees. A finding under a control can also
coexist with a control an auditor passes on the strength of other evidence.

That distinction is what makes the document usable. A report that claimed the
control were satisfied would need an assessor's authority it does not have. A report that says "these findings bear on these clauses, and here is what I could
not place" is an input to the assessor's judgement. It is the only kind of
compliance claim a scanner can honestly make.

## What the report does not say

A control with no row has no finding in the scan that produced the document. That
is not a statement that the control is satisfied.

The report states which scanners failed and which never ran. A failed scanner
leaves its classes unrepresented, so a quiet control may be quiet because nothing
looked. The report lists that gap before it lists any control.

An input that is not a contract document fails the command. It reads as nothing
else, because a truncated file would otherwise read as a scan with no findings.

`tests/compliance/audit-report.test.ts` holds each of these: the unmapped list,
the conservation of counts, the coverage gap, and the absence of any sentence
claiming a control is met.

## What this does not do

The map covers weakness classes, not controls. A control met by a policy, a
review process or a configuration baseline is not evidenced by a scan.

Penetration testing, deployed-state drift and runtime behaviour are outside the
tool. IEC 62443-4-1 SVV-4 and SVV-5 are outside it too, so a 62443 row here is
development evidence and not a test report.

Reachability changes how a reader weighs a finding. It does not change which
control the finding bears on, so the map ignores it.

## The conformance annex

`arniko annex` writes the clause-by-clause annex for a run: the coverage, the
reachability split, the SBOM, the resolved container digest, and tables for
IEC 62443-4-2, the EU Machinery Regulation and the Cyber Resilience Act. Each
clause is `met`, `not_met`, `not_applicable` or `not_evidenced`, with the
evidence pointer. `docs/annex.md` is the operator document. The cited clause table is [`regulatory-mapping.md`](regulatory-mapping.md).
