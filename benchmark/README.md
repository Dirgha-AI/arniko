# The benchmark corpus

`arniko benchmark` scores Arniko against the cases in this directory and writes
`docs/benchmark-report.md`. The report is the measurement behind the claim that
Arniko does not fabricate and that its states mean something; the numbers move
only when the code does, because the corpus is fixed and labelled.

## Layout

```
benchmark/
  corpus/<category>/<case-id>/
    case.json          the label, written before the first run
    vulnerable/        the tree with the vulnerability
    safe/              the same file with the fix applied
    negative/          a tree that looks wrong and is not (negatives only)
  rules/               the opengrep rule packs, and a fixture for every rule
  baseline.json        the last published run, for the nightly's regression check
```

A case is either vulnerable with a safe twin, or a negative. The twin is the
point: a corpus of vulnerable files alone cannot catch a scanner that flags
everything, and the pair does.

## `case.json`

```json
{
  "id": "imagemagick-convert",
  "category": "command-injection",
  "cwe": "CWE-78",
  "cve": "CVE-2016-3714",
  "reachable": true,
  "justification": "The uploaded filename is interpolated into a shell command.",
  "added": "2026-11-24",
  "scanners": ["opengrep", "bearer"],
  "expect": ["opengrep", "bearer"],
  "vulnerable": { "files": ["src/media/thumbnail.ts"], "lines": { "src/media/thumbnail.ts": [9] } }
}
```

- `scanners` is what runs on the case, including on its safe twin, which is where
  a false positive shows up. `expect` is the subset that has to detect the
  vulnerable tree; recall is scored against it.
- `reachable` is true only when an HTTP route or a CLI entry in the fixture really
  reaches the sink. It is what the per-state column is measured on.
- `vulnerable.lines` is where a detection has to land, within two lines. Adapters
  differ on whether they report the sink line or the call above it, so the window
  is explicit.
- `rules` narrows a whole-file label to the checks that describe the
  vulnerability. Without it, any finding in the labelled file counts, and a check
  about something else in the same file — a missing HEALTHCHECK in a Dockerfile
  that also runs as root — would count as detecting the bug.
- `added` is the date the case joined the corpus, and it is never backdated.

The loader refuses a case that breaks a rule — an expectation without a safe twin,
an `expect` naming a scanner that is not in `scanners`, a label pointing at a file
that is not there — and reports every problem at once rather than skipping the
case. A case nobody loaded is a case missing from both the numerator and the
denominator.

## Rules that keep it honest

- No per-case tuning. A case a scanner misses is published as a miss; the label
  is never rewritten to match what the scanner says.
- No dropping a case because it is hard. A case leaves the corpus only when its
  label was wrong, with the reason in the commit that removes it.
- Labels come from the vulnerability — the file, the lines, the category, whether
  it is reachable — never from Arniko's output.
- A case that cannot be scored is reported as excluded with its reason, and the
  exclusions are counted in the report beside the precision numbers.
- The opengrep rule packs ship with the corpus, because Arniko bundles no
  ruleset of its own. They are written from the vulnerability class, with no
  rule that names a case, and the report says so.

## Packs, and the fixture every rule carries

`rules/` holds one `.yml` per pack. Each file opens with two lines a result can
cite, because a rule set that cannot be named and versioned cannot be argued
with:

```yaml
# pack: arniko-crypto-java
# version: 1.0.0
```

Beside them, `rules/fixtures/<pack>/<rule>/{vulnerable,safe,negative}/` holds the
three files a rule has to tell apart. `vulnerable` is the weakness; `safe` is the
same code with it fixed; `negative` looks wrong and is not — a `Cipher.getInstance`
whose transformation comes from configuration and only the refusal names `DES`, an
`MD5` header the code rejects, a `Signature.getInstance("Ed25519")` beside a
migration note that mentions `SHA1withRSA`. The negative is where a grep
pretending to be a rule gets caught: it contains the same call, and the rule still
has to refuse it.

`tests/benchmark/rules.test.ts` asserts all of it: every pack is versioned, every
rule has the three directories, every rule fires on its own vulnerable file, and
no rule in any pack fires on any safe twin or negative. The test runs wherever
opengrep is installed (the testbed image), and refuses rather than skips when a
rule has no fixture.

The packs are ours, and the corpus and suite reports say which pack produced a
detection. A suite that names a pack in its descriptor runs it beside its pinned
registry pack, so the number describes one configuration.

## Running it

```sh
# in the testbed image, where the scanners are pinned
./scripts/e2e.sh --benchmark --no-build

# with the scanners on PATH
arniko benchmark --output benchmark/results.json --report docs/benchmark-report.md

# one category while iterating on a case
arniko benchmark --only weak-crypto --format table

# re-render the report from a results file without scanning
arniko benchmark --from benchmark/results.json --report docs/benchmark-report.md
```

When the numbers legitimately change — a scanner is upgraded, a rule improves —
copy the new `results.json` over `benchmark/baseline.json` in the same pull
request, and say why in the description. The nightly compares against the
baseline and fails when a case that was caught is not caught any more.
