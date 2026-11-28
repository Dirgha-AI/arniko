# What the C graph reads in real C trees

The C and C++ extractor reads a minority of the files in three public C trees, and
most of the sinks it does extract answer `not_analysed`. Call binding is not the
weak part: 93–99% of repo-internal call sites bind. Parse coverage and entry-point
reachability are.

This page is a measurement, not a benchmark. There are no labels and no
true-positive rate, because there are no C rules yet to score. The numbers exist
to size the work that makes a C rule pack worth writing, and to stop a follow-up
from being planned against fixture code.

## The trees

| tree | commit | what it is |
|---|---|---|
| [git](https://github.com/git/git) | `77904e546de3bd940621092ecec47a88d0cede5d` | a large program, 644 `.c` files, hand-rolled dispatch through a function-pointer table |
| [zlib](https://github.com/madler/zlib) | `617e19a81f38c15ff04de9f86882f42ad8a8ffd1` | a portable library, export and storage macros on almost every declaration |
| zlib core | same | the 26 top-level `.c` and `.h` files of the same checkout, copied into their own directory: the library without `contrib/` and `examples/` |
| [jq](https://github.com/jqlang/jq) | `5c001b18d7237cce1fdba63608732163f978dd23` | a mid-size program, macro-heavy containers and a table-driven parser |

Shallow clones, checked out as they are. Nothing in any tree was edited, and the
index is written to a temporary directory so a corpus checkout stays clean. The
one derived tree is zlib core, and it exists because zlib's `contrib/` examples
add their own `main` functions, which hide the library case.

## How to reproduce

```sh
pnpm build

git clone --depth 1 https://github.com/jqlang/jq.git  ~/.capy/work/corpus/jq
git clone --depth 1 https://github.com/madler/zlib.git ~/.capy/work/corpus/zlib
git clone --depth 1 https://github.com/git/git.git    ~/.capy/work/corpus/git-scm

node scripts/graph-census.mjs ~/.capy/work/corpus/git-scm --gaps
```

`scripts/graph-census.mjs` builds an index for the tree, and counts what the walk
saw and what it read. It binds every call site, and traces every sink at its own
line with its own weakness. `--gaps` re-parses each modelled file and names the construct
that stopped it. `--json` prints the same record for a script to read.

The figures below come from `tree-sitter-c` 0.24.1 and `tree-sitter-cpp` 0.23.4,
with `PARSER_VERSION` 5 and `RESOLVER_VERSION` 9 (`src/graph/indexer.ts`). A newer
grammar or a bumped parser version changes them.

## Files

| tree | seen | modelled | parsed | parse failures |
|---|---|---|---|---|
| git | 2365 | 993 | 599 | 394 |
| zlib | 89 | 76 | 20 | 56 |
| zlib core | 26 | 26 | 1 | 25 |
| jq | 89 | 50 | 27 | 23 |

`seen` counts every source file the walk met. `modelled` is the subset in a
language the graph has a grammar for. A file whose parse reported an error counts
as a failure, not as parsed, because the part the grammar rejected is the part
nothing analysed.

Why the files did not parse, from `--gaps`:

| construct | git | zlib | jq |
|---|---|---|---|
| macro where a statement goes (`for_each_string_list_item(...) {`) | 118 | 5 | 4 |
| macro in a declarator (`local`, `ZEXPORT`, `FAR`, `WINAPI`) | 94 | 39 | 2 |
| macro in a parameter list (`struct repository *repo UNUSED`) | 87 | — | — |
| directive the grammar cannot resume from | 12 | 4 | 5 |
| other | 83 | 8 | 12 |

The grammar is handed raw source. It has no preprocessor, so any file that uses
one in a syntactic position fails. It fails as a whole file rather than as a
region.

zlib is the clearest case. `local` is `#define local static` in
`zutil.h`, and `ZEXPORT` and `FAR` expand to nothing on Linux. Every function in
`deflate.c` or `gzwrite.c` starts with one of them.

Six of zlib's macros expanded by hand — `local`, `z_const`, `ZEXTERN`, `ZEXPORT`,
`FAR`, `ZLIB_INTERNAL` — take zlib core from 1 parsed file to 12 of 26. The rest
of the failures are further macros (`ZEXPORTVA`, `TCONST`) and a few genuine
grammar gaps. So the wall is the missing preprocessor, not tree-sitter's handling
of C.

## Calls

| tree | call sites | repo-internal | bound | share |
|---|---|---|---|---|
| git | 81699 | 50042 | 49537 | 99.0% |
| jq | 6377 | 4517 | 4481 | 99.2% |
| zlib | 2654 | 979 | 912 | 93.2% |
| zlib core | 1021 | 353 | 348 | 98.6% |

A repo-internal call site is one whose target name the tree defines somewhere.
That is the fair denominator, since a call to `memcpy` has nothing in the tree to
bind to. zlib's lower share comes from the files that half-parsed. A call in the
part that survived can point at a function in the part that did not.

Binding is the capability that works. A rule pack that trusts the call graph is
not betting on the wrong thing.

## Entry points

| tree | entries | kinds |
|---|---|---|
| git | 12 | 5 `main`, 3 `getchar`, `wmain`, `sys read`, `sys.argv`, `__main__` |
| zlib | 22 | 19 `main` (`contrib/`, `examples/`), 2 `scanf`, 1 `getchar` |
| zlib core | 2 | 2 `main` |
| jq | 3 | `main`, `wmain`, `sys.argv` |

zlib core has no `main` in its libc sense. Its two entries are the build tools in
`crc32.c:565` and `inftrees.c:386`, both inside `#ifdef MAKECRCH` and
`#ifdef BUILDFIXED`. The extractor does not evaluate `#ifdef`, so it sees a
`main`, and `hasCMain` (`src/graph/build.ts:1775`) classifies the tree as a
program. The library-export entry path — every symbol with external linkage —
therefore never fires on a library that ships an optional build tool behind an
`#ifdef`, which is most portable C libraries.

## Sinks and states

| tree | sinks | `exploitable` | `reachable` | `not_analysed` |
|---|---|---|---|---|
| git | 1110 | 2 (0.2%) | 20 (1.8%) | 1088 (98.0%) |
| zlib | 104 | 14 (13.5%) | 15 (14.4%) | 75 (72.1%) |
| zlib core | 22 | 0 | 1 (4.5%) | 21 (95.5%) |
| jq | 36 | 14 (38.9%) | 11 (30.6%) | 11 (30.6%) |

Every `not_analysed` sink on git, zlib and jq has the same cause: no entry point
reaches the code. None of them is "line outside any function" or "file not
indexed". On zlib core 21 of 22 also carry "the file carries a parse error", which
is the more specific reason and is reported first.

git is the instructive number. `git.c:625` puts `#ifndef WITH_BREAKING_CHANGES`
inside the `commands[]` initializer, which the grammar cannot read. `git.c` is
where control enters the tree — `main` in `common-main.c:4` calls `cmd_main` in
`git.c`, which dispatches through the `commands[]` table.

With `git.c` unparsed, `run_builtin` has no caller in the graph at all (0, not
few), and 98% of a 2365-file tree is undecided. One directive inside one initializer costs that.

Separately, control arriving through a function-pointer table is not an edge the
resolver builds. Even with `git.c` parsed, `cmd_commit` is reached by a pointer
read out of `commands[]`, so the dispatch spine would still stop there. On git it
does not matter which of the two limits you fix first; both have to go.

## What this means for a C rule pack

A rule fires on an extracted sink and reports the state the tracer gives it. On
these trees that state is `not_analysed` for 72–98% of sinks, with the reasons
above. A rule pack shipped now would be measurable only against fixture code, and
its real-world output would be mostly undecided.

In the order the numbers argue for:

1. Preprocessor handling for the four construct classes at the top of this page.
   A sound version reads the file's own `#define`s and expands object-like macros
   in declarator and parameter positions, or fails the file with a reason that
   names the construct.
2. Edges from a function-pointer table to the functions it stores, so redirecting
   dispatch (git's `commands[]`, zlib's `gzFile` callbacks) does not sever
   reachability.
3. Entry-point detection that does not treat a `main` inside `#ifdef` as proof the
   tree is a program.
4. The rule pack, written against the sinks that survive 1–3.

Rules that only need a sink and its local argument (a `strcpy` into a fixed
buffer) are already reportable. They would answer `reachable` or `not_analysed`,
never `exploitable`, because nothing proves a value reaches them.

## What this page is not

- Not a security benchmark. There are no labels, so there is no recall here.
- Not a claim about all C. Three trees, three styles: portable macro-heavy C, a
  macro-light tool, and a large program with hand-rolled dispatch.
- Not a statement about non-C languages. The census counts them when a tree has
  any (git carries 3 Python and 7 JavaScript files), but nothing here reads those
  numbers.
- `not_analysed` is the tracer's honest answer, not an error: it seeds values at
  entry points only, so code no entry reaches is outside what it can decide.
