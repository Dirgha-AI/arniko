# 0019. A conformance tool is tested against checks that are wrong

- **Status:** Accepted
- **Date:** 2026-11-24
- **Governs:** `src/extensions/`, `tests/extensions/`, `docs/extensions.md`
- **Decision owner:** Department 1 — Scanners and adapters

## Context

`arniko check test` is the thing that tells a customer their check works. It runs a
check's own fixtures and fails when the check did not fire on a vulnerable one. A
tool like that is only worth what its failures are worth. Its own test suite will
not find the case it forgets.

The first version of it passed every test in `tests/extensions/harness.test.ts`
while certifying the wrong thing. It failed a clean example only when the run had
read no file at all (`harness.ts:114`). A clean fixture that the check partly read
came back green:

```
ok    ACME_PUBLIC_BUCKET_ACL :: private-acl-but-one-undecided (quiet on clean)
2 example(s) passed.      EXIT=0
```

The fixture held one `private` bucket and one `acl = var.acl` bucket. The engine
had called the second one `unknown`, and the outcome said so. A second form of the
same failure needed no Terraform.

A text check whose clean fixture held one text file and one binary file printed
`ok … (quiet on clean)`. Its outcome recorded `"1 file(s) were not read: blob.tf
(binary)"`.

Both examples were found by a reviewer, not by the harness suite. The suite only
contained harnesses that were wrong in ways the author had already thought of.

## Decision

Every conformance or certification tool in this repository is tested with the input
that should make it fail. It is tested with the input that should make it pass as
well. For `src/extensions/harness.ts` that means each rule has a fixture that trips
it.

Some trip a check whose pattern does not match its vulnerable example, or a
check that fires on its clean example. Others catch a finding on the wrong line, a
bundle with no checks, a clean example that left a matched file unread, or a clean
example with an unresolved decision. The six live in
`tests/extensions/harness.test.ts`.

The rule generalises to any tool whose answer is "this is fine": a gate, a linter,
a validator, a parser's acceptance test. Its suite must contain the input it is
supposed to reject. Each such test must fail when the tool's rule is removed.

## Consequences

- `CheckOutcome` carries `undecided`, because a clean example cannot be judged
  without knowing what the check could not decide (`src/extensions/types.ts`).
- The harness fails on a skipped file or an unresolved decision. The reason names
  the file or the count.
- A new harness rule arrives with the fixture that trips it, in the same commit.
- The cost is one or two fixtures per rule and a slower harness suite; the module
  pays it.

## What would reverse this

A conformance tool whose output nothing acts on. A suite that asserts a tool's
rejections proves the tool does something. A tool nobody gates a merge on does not
need the proof.
