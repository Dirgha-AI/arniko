# Recall of the six language packs

This is the measurement behind the claim that the C, Go, Kotlin, PHP, Ruby and
Scala packs detect the classes they name. The packs are `rules/first-party/`
`{c,go,kotlin,php,ruby,scala}.yml`. The corpus is 42 labelled cases in
`benchmark/corpus/`, and opengrep 2.0.0 is the only engine that ran.

## How to reproduce

```sh
# one command, after opengrep 2.0.0 is on PATH
node scripts/language-recall.mjs --json benchmark/languages-results.json

# one language while iterating
node scripts/language-recall.mjs --language go
```

The script reads each case's own `case.json`. The category is the class. The `vulnerable.files` and `vulnerable.lines` say where a detection has to land. The `safe/` tree beside it is where a detection is a false positive.

A finding counts when two things hold. The class the rule declares matches the case's category, and the finding lands within two lines of a labelled line. Nothing is re-derived, so a number here is a number about the labels.

## The numbers

| language | pack | cases | caught | recall | findings on safe trees | precision |
|---|---|---|---|---|---|---|
| C | `arniko-core-c` 1.0.0 | 7 | 7 | 100.0% | 0 | 100.0% |
| Go | `arniko-core-go` 2.0.0 | 7 | 7 | 100.0% | 0 | 100.0% |
| Kotlin | `arniko-core-kotlin` 1.1.0 | 7 | 6 | 85.7% | 0 | 100.0% |
| PHP | `arniko-core-php` 2.0.0 | 7 | 7 | 100.0% | 0 | 100.0% |
| Ruby | `arniko-core-ruby` 2.0.0 | 7 | 7 | 100.0% | 0 | 100.0% |
| Scala | `arniko-core-scala` 1.0.0 | 7 | 7 | 100.0% | 0 | 100.0% |

Every case carries a safe twin with the fix applied, and no rule fired on any of
the 42 safe trees. That is the precision column: 42 trees that must stay clean,
all of them clean.

By class, across the six languages:

| class | cases | caught |
|---|---|---|
| command-injection | 6 | 6 |
| sql-injection | 12 | 11 |
| path-traversal | 6 | 6 |
| deserialization | 6 | 6 |
| weak-crypto | 6 | 6 |
| template-injection (Go) | 1 | 1 |
| code-injection (Ruby) | 1 | 1 |
| file-inclusion (PHP) | 1 | 1 |
| buffer-overflow (C) | 1 | 1 |
| weak-randomness (Kotlin) | 1 | 1 |
| xxe (Scala) | 1 | 1 |

Six of the twelve SQL cases put the sink in the handler. The statement sits in a
helper in the same file, which is the split a good codebase makes. Five of the
six languages follow it.

## What the packs on `main` measured before this

Go, Ruby and PHP already had packs, each with the six shared classes and no
corpus of its own. Scored against this corpus on the tree before this change,
each caught 6 of 7 cases. Between them they reported seven findings on the safe
twins:

| language | caught | findings on safe trees |
|---|---|---|
| Go | 6/7 | 3 |
| Ruby | 6/7 | 2 |
| PHP | 6/7 | 2 |

Each false positive was on the fix itself: `exec.Command("ping", "1", host)`,
`system("tar", "xf", …)`, `escapeshellarg(…)`, `File.basename(…)`,
`basename(…)`, and a JSON decoder. In other words a service that had already
fixed the defect still got a finding for it, and the finding's own message
recommended the code it was flagging. Those three packs are replaced at 2.0.0
rather than patched, because the sink sets change rather than grow.

The packs at 2.0.0 pass the same fixture triples the packs they replace were
tested against. That is what makes the replacement safe to review: a rule that
lost an upstream shape would fail `tests/benchmark/shipped-packs.test.ts`.

## The miss

`kotlin-helper-query` is missed. The handler calls `statementFor(call.request.queryParameters["name"]!!)`. The helper in the same file interpolates the value into the statement, and the handler executes the result. Opengrep does not carry Kotlin taint across a call, even with `taint_intrafile: true`.

The statement never reads as tainted. The same shape is caught in Go, Ruby, PHP, C and Scala. That difference is why the Kotlin rule states the gap in `arniko.limitation` instead of leaving it to be inferred.

## What this measures, and what it does not

These cases were written by the author of the rules, in the same sitting. The number says the packs fire on code outside their own fixtures. It also says they stay quiet on the fixed version of that code. It does not say they find real-world bugs at this rate.

Forty-two cases is a small corpus, and one missed case moves a language's recall by 14 points. Read it as a floor, not a field result.

What it does not cover:  - **Sources the rules do not name.** Examples are a Go service reading a queue, a Ruby job reading its arguments, and a PHP script reading a session. None of those is a source in these packs, so a corpus built from them would score zero. - **Flow that crosses files.**

Every case keeps source and sink in one file, which is what `taint_intrafile` covers. - **The product path.** This runs opengrep directly. `arniko benchmark` is where a number about the product comes from, and it is the Java and Python figures in `docs/rules.md`.

The corpus is the place a miss is fixed. A case's label is never rewritten to
match a scanner. A case leaves the corpus only when its label was wrong, and the
commit that removes it carries the reason.

## What an independent review changed

An adversarial review of this branch found six limitation sentences that said
something the rules do not do. It found one sink branch that could never fire,
and one pack that shipped the wrong version. Each is fixed, and each fix can be
checked:

- `arniko.deserialization.c` now says a length taken from the message is
  reported whether or not it was checked first. The safe twin validates the
  length into a local, which is the shape the rule does not match.
- `arniko.deserialization.go` gives its `yaml.Unmarshal` branch its own focus, so
  both decoders fire. The vulnerable fixture carries both.
- `arniko.path-traversal.kotlin`'s safe twin now reads through the sink, so
  deleting `pattern-sanitizers` makes the fixture suite fail. It was the one rule
  of the six packs where the discriminating element could be removed silently.
- Three limitations claimed taint does not cross a call. That is wrong for Go,
  C and PHP. Only Kotlin behaves that way.
- `arniko-core-php` declares 2.0.0, so the version a finding cites names the
  bytes that ran.
