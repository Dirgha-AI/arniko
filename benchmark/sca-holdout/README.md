# SCA holdout — dependency-CVE precision on the 249-repository corpus

The record behind the dependency-CVE precision figure in
[`docs/dependencies.md`](../../docs/dependencies.md): one sampled world of 250
findings from the 249-repository corpus, labelled blind by an independent
reviewer under `CODEBOOK.md`. The procedure matches the real-repository study in
[`benchmark/real-repos/`](../real-repos/README.md): a codebook, independent
labels, and a Wilson 95% interval on the labelled sample.

## Files

| File | What it holds |
| --- | --- |
| `sample.jsonl` | The 250 sampled findings: repository, lockfile, package, installed version, ecosystem, advisory id, fixed version, scope and origin. |
| `labels.jsonl` | The 250 labels: `true_positive`, `false_positive` or `abstain`, with confidence and a short reason. |
| `dossiers.jsonl` | The labelling input for the 250 findings: repository metadata, top-level layout, manifest files, the manifest beside the lockfile and the README head. |
| `corpus.jsonl` | The 249-repository corpus with the pinned commit for each repository. |
| `CODEBOOK.md` | Labelling codebook v1.0: threat model, label definitions and how to read the context. |
| `population.json` | The corpus counts per ecosystem from the SANC-384 scan (8,275 findings), the weights for the design-weighted estimate. |
| `scripts/compute-precision.mjs` | Recomputes the counts, the Wilson intervals, the per-ecosystem split, the design-weighted estimate and the stable-key digest. |
| `precision.json` | The output of that script. |

## Identity

The stable key of a finding is `(repo_id, ecosystem, package, version, id, file)`.
The ordinal `item_id` (`SANC384-#####`) is a row number in one draw and is not
identity. The 250 stable keys are unique; sorted and joined by newline their
SHA-256 is
`417c6729553dd0463ef4019490091d3c76cc02fe11b8ef74fd60048cd4d892e2`.

## Method

- **Corpus and scan.** 249 public repositories at pinned commits
  (`corpus.jsonl`), scanned with the SANC-384 build (PR #78, merged as
  `f2dc565`) and the bundled seven-ecosystem OSV snapshot: 8,275 findings
  across 127 repositories, 122,950 packages checked, 4,589 development-only
  findings excluded, 13,672 unresolved declarations, 0 unchecked.
- **Sample.** 250 findings drawn once, stratified by ecosystem (seed 384), from
  the 8,275 findings. This is the one sampled world; earlier draws are not
  reused and no paired improvement across draws is claimed.
- **Labels.** One independent reviewer (Kimi K3.1-Pro) labelled all 250 against
  `CODEBOOK.md` v1.0 and the dossiers in `dossiers.jsonl`: 209 true positives,
  35 false positives, 6 abstain. One dossier (`SANC384-05007`) failed to build
  and was labelled abstain from the error alone.
- **Precision.** TP / (TP + FP) with abstain excluded from the denominator:
  209 / 244 = 85.7%.
- **Interval.** Wilson score 95% (z = 1.959963984540054) on the unweighted
  labelled sample: 80.7%–89.5%.
- **Abstain-inclusive rate.** TP / (TP + FP + abstain): 209 / 250 = 83.6%
  (Wilson 95% 78.5%–87.7%). No abstain is promoted to a true positive.
- **Weighting.** The design-weighted estimate is 85.8% (6,927 estimated true
  positives and 1,142 estimated false positives over the 8,275-finding corpus),
  computed from `population.json` by weighting each ecosystem stratum by its
  share of the corpus. It describes the stratified design and carries no
  binomial interval; the interval above is the unweighted sample interval.

## Result

| Metric | Value |
| --- | ---: |
| Sample | 250 |
| True positives | 209 |
| False positives | 35 |
| Abstain | 6 |
| Precision, TP / (TP + FP) | 85.7% (209 / 244) |
| Wilson 95% interval | 80.7%–89.5% |
| Abstain-inclusive rate | 83.6% (209 / 250) |

By ecosystem (TP / FP / abstain): npm 130 / 25 / 5; PyPI 36 / 8 / 1; crates.io
26 / 0 / 0; Go 8 / 0 / 0; Maven 8 / 0 / 0; RubyGems 1 / 2 / 0. The corpus
produced no Packagist findings.

Residual false positives (35 of 250): 25 lockfiles in sample, tutorial, website,
demo, template, spike or paper-reproduction directories the path policy does not
name; 8 development-only or build-tooling dependencies the lockfile does not
mark as development; 2 findings for CVE-2023-54404, which the reviewer judged
withdrawn upstream and the GHSA feed still carries active.

## Reproduce

```sh
node benchmark/sca-holdout/scripts/compute-precision.mjs
```

The script fails when a sample item has no label, a label names an unknown item,
a label is duplicated, or two sample items share a stable key.
