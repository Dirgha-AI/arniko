# Triage: severity, identity and duplicates

Triage is the step between the scanner adapters and every report surface. The
adapters each speak their own dialect. Triage settles three questions once, for
all of them: how severe a finding is, what identifies it across runs, and when
two findings are one.

The module is `src/triage/`. It is pure and offline: no scanner runs, no network
and no clock.

## 1. Severity

The canonical scale is `critical`, `high`, `medium`, `low`, `info`, `unknown`.

`unknown` is a real answer. A finding whose tool said nothing and carried no
score is not `info`: `info` is a decision that it matters little, and `unknown`
says nobody decided. The five-level scan model has no `unknown`, so
`severityForScanModel` projects it to `info` and the assessment keeps the
original answer beside it.

One assessment per finding, from the strongest evidence available:

1. **A CVSS vector.** Base score is computed offline for v3.0, v3.1 and v4.0.
   v3 is the specification's arithmetic. v4 is its MacroVector method, with the
   normative lookup table reproduced as data in `cvss.ts`.
2. **A numeric score** in 0..10. Anything outside that range is `unknown`, not a
   clamped number.
3. **A SARIF level**: `error` is high, `warning` medium, `note` low, `none` info.
4. **The tool's label**, through one synonym table (`blocker`, `moderate`,
   `Negligible`, `informational`, and so on).
5. **`unknown`** when nothing above applies.

Every assessment keeps `original`: the tool's own word or number, unchanged.

A CVSS vector is the only input that explains itself. That is why it wins over a
label, even when the label says `critical`.

## 2. Identity

A fingerprint is a digest of what a finding is about. The recipe depends on the
class:

| Class | Identity | Correlation |
|---|---|---|
| `secret` | rule + place + digest of the value | digest of the value |
| `vulnerability` | package + version + advisory | package + advisory |
| `sast` | rule + place + digest of the evidence | weakness + place |
| `iac` | check + place + resource | resource |
| `sbom` | component + version + issue | component + issue |
| `other` | rule + place + digest of the title | rule + place |

Two rules make the digest stable:

- **Paths are normalised** to POSIX form and made relative to the scan root. A
  checkout at `/home/a/repo` and one at `/tmp/b/repo` produce the same key.
- **Messages and titles are not identity** (the `other` class is the exception,
  because it has nothing else). Wording changes between tool versions; the
  finding does not.

A secret value never enters a key. When an adapter holds the value it is hashed
with a domain separator and discarded. When it holds only a redacted form, the
redaction is hashed. Keys can be logged and compared; the credential cannot be
read out of them.

Ids are `fnd_` plus 16 hex characters of the fingerprint. Findings that share a
fingerprint are told apart by a digest of their differing content, never by
their position, so a reordered report assigns the same ids.

## 3. Deduplication and correlation

Two relations, deliberately different:

- **Merge** happens only when fingerprints are equal: same class, rule, place
  and content. The survivor is the most severe member, then the first by tool
  name. It keeps every source in `metadata.mergedSources`, and its severity is
  the highest any member had.
- **Correlate** groups findings that describe one underlying issue without
  being one row. The same credential in two files, one CVE for one package from
  two scanners, two checks on one IaC resource. Each keeps its own id and
  address, and each names the others in `related`.

Correlation never merges. A report that merged on the correlation key would lose
the second location, and the second location is why the credential has to be
rotated twice.

`merge` has three modes: `all` (default), `cross-tool` (only groups more than one
tool reported) and `none` (fingerprint and correlate only).

## 4. Measurements

The fixture corpus is a six-tool scan of one small repository, pinned in
`tests/triage/fixtures.ts`:

- **32 findings in, 22 out, 10 merged.** The reduction is **31.25%**.
- Five correlation groups cover thirteen findings.

The false-merge estimate needs labels. Thirteen pairs are labelled, seven as the
same issue and six as near misses (same package different CVE, same rule
different file, same check different resource, different secret):

- Three exact merges, **zero false merges**: rate **0%**.
- Seven correlations, **zero false correlations**: rate **0%**.

The requirement is a rate below **2%** on both relations. The method is
`estimateFalseMerge`: a rate is reported over the pairs it applies to. A metric
that cannot fail proves nothing, so one test feeds it a planted fault and
requires it to report the fault and fail the requirement.

Every number above is pinned by a test. A change that moves one has to say why.
