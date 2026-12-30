---
title: Reachability
sidebar_position: 3
---

# Reachability

A scanner reports a line of code. It does not say whether a request can reach
that line. A `child_process.exec` inside an admin helper nobody calls and one
behind `POST /run` look identical in a queue of two hundred findings.

The code graph answers that one question. It parses the repository, builds a call
graph and a value-flow graph, and traces a finding back to an entry point with an
ordered path. No model is called. Every answer is either backed by a path or says
the graph cannot tell.

## What it reads

Parsing is tree-sitter, one pass per file. The graph binds 33 languages, from
TypeScript, JavaScript, Python 3 and Java to Bash, Lua, Solidity, Move, Hack,
Dart and YAML. `arniko graph languages` prints those identities, JSX as its own
row, plus the Terraform and Dockerfile readers. Everything else is skipped and
its findings stay `present`.

A `.tsx` file is parsed with the TypeScript grammar, not the TSX one. JSX regions
produce parse errors, and a call inside JSX is not followed. The rest of the file
is analysed normally, and `arniko graph build` reports the parse-error count.

| Kind | Recognised |
|---|---|
| Entry points | Express, Fastify, Hono, Koa and NestJS routes; Next.js route handlers and `pages/api`; Flask, FastAPI and Django views; Spring MVC and JAX-RS mappings; servlet methods; Click and Typer commands; `public static void main`; any function reading `process.argv`, `sys.argv` or stdin |
| Sinks | Command execution, SQL, file write, file read, code evaluation, deserialization, outbound HTTP |
| Skipped | `node_modules`, `dist`, `vendor`, `.venv`, `tests`, `.d.ts` and `test_*` files |

Dependencies and tests are skipped on purpose. A taint path through
`node_modules` is never the answer to "is this finding reachable", and test code
has no attacker-controlled entry.

## The four answers the graph gives

| Graph answer | Meaning | Becomes |
|---|---|---|
| `exploitable` | A value path from an entry point's input to the sink argument was proven | `reachable`, with the path |
| `reachable` | The sink sits in a function an entry point reaches; no value path proven | `present` |
| `unreachable` | No entry point reaches the function holding the finding | `unreachable` |
| `not_analysed` | The file was not indexed, the line is in no function, or the repository produced no entry points | `unknown`, with the reason |

The graph's own strongest answer is not the contract's strongest state. A proven
taint path is a route a human can walk, and the contract reserves `exploitable`
for a check that executed. Nothing in the graph runs an exploit, so nothing it
produces claims one.

## The index

`arniko graph build --target .` writes `<target>/.arniko/graph.db`, and
`graph trace` reads that same file. A cold build re-parses every file. A rebuild
re-hashes and parses only what changed. The recorded measurements on a
96,550-line repository are 3.97 s cold, 0.30 s with nothing changed, and 0.34 s
after a one-file edit.

A **scan** resolves its index in a different order, because a scan target is
someone else's repository and sometimes a read-only mount. Dropping `.arniko/`
into it is a surprise at best and a failed analysis at worst. So a scan uses, in
order:

1. An explicit root: `--graph-index <dir>` or `ARNIKO_GRAPH_INDEX`.
2. The index a `graph build` already wrote in the tree.
3. A per-target directory under the user cache,
   `$XDG_CACHE_HOME/arniko/graph`, or `~/.cache/arniko/graph` when unset.

The cache rather than the shared temp directory, because a world-writable,
predictable path can be created by another local user first.

A target that contains the cache — a scan of a home directory, or of `/` — has no
location that is both incremental and outside the tree. The analysis reports
`mcp_index_inside_target` and the findings stay `present`.

The store is `node:sqlite`, which ships with Node 22.5 and later. Arniko requires
Node 22.13 or newer, so the graph store is always available.

Three ways to control it:

- `--graph` forces the analysis on and `--no-graph` turns it off for one run.
- `ARNIKO_GRAPH=0` turns it off for every scan in the environment.
- `--graph-index <dir>` or `ARNIKO_GRAPH_INDEX=<dir>` moves the index.

## How well it works, measured

The repository records a validation run against four known vulnerabilities, each
taken from a published advisory naming the file and the pre-fix line.

| Result | Count |
|---|---|
| Correct, with a full path | 1 of 4 |
| Right function, no proven value path | 1 of 4 |
| Missed | 2 of 4 |

Feeding every sink the graph found in the same repository back in as findings
gave 1 `exploitable`, 37 `reachable` and 274 `unreachable` out of 312.

That last number is not a claim that 88% of the code is dead. It is two effects
compounding. Most filesystem and process calls in a content system are not
request-reachable. And only 41% of the repository's internal calls resolve to a
function the repository defines, so a function behind an unresolved call counts
as unreachable whether it is or not.

The measurements and the commands that reproduce them are in
`src/graph/README.md`, beside the code that produced them.

## Where it is approximate

Each of these can produce a wrong answer. They are listed so a reviewer can weigh
them instead of trusting the output.

1. **An unresolved call passes its arguments through.** If the callee cannot be
   bound, the graph assumes its result derives from its input. Without this, taint
   dies at every wrapper. With it, an unresolved sanitiser on the path produces a
   false `reachable`.
2. **No aliasing or points-to analysis.** Taint follows member paths, not heap
   objects. `const a = req; exec(a.cmd)` works. `const a = [req][0]` does not.
3. **All returns merge.** Every `return` in a function shares one symbol, so a
   value returned on one branch taints a variable assigned on another.
4. **No flow across a request boundary.** A value written to a datastore, a
   queue or a database and read back later is out of reach. This is the largest
   source of false negatives in the recorded run.
5. **No constructor dispatch through a registry.** A helper chosen at runtime
   from a database driver map, a plugin registry or a factory has no static edge
   to its caller.

## Proposed bindings are data

The graph can read call edges a binder proposed, and it treats those proposals
as input rather than as truth.

```bash
arniko graph candidates --out payload.json      # unresolved sites with candidate targets
arniko graph build --bindings decisions.json    # choices supplied as data
```

A builder still has to find a path through the proposal. When it does, the route
is `reachable` at low confidence, `judgement.rule` reads
`graph_reachable_inferred`, and each proposal appears in the document's
`bindings` array with its proposer and hashes. An inferred route can never be
`exploitable`.

## Commands

```bash
arniko graph build --target .                  # index, incremental by default
arniko graph trace --finding src/db.ts:42       # trace one location
arniko graph classify --findings scan.json      # annotate a scan document
arniko graph candidates --out payload.json      # unresolved call sites
arniko graph stats                              # what the index holds
```
