# 0035. Reachability resolves declared types, scoped values and call sites, and leaves the rest open

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `src/graph/build.ts`, `src/graph/parse/php.ts`, `src/graph/parse/python.ts`, `src/graph/parse/ruby.ts`, `src/graph/parse/typescript.ts`, `src/graph/trace.ts`, `src/graph/types.ts`, `src/graph/indexer.ts`, `tests/graph/php-resolution.test.ts`, `tests/graph/python-chain.test.ts`, `tests/graph/c-fields.test.ts`
- **Decision owner:** Department 2 — Code graph and analysis

## Context

The 32-repository study reproduced on `main` answered `reachable` or
`unreachable` for 7 of 136 alerts (5.1%). It answered `unknown` for 107
(78.7%). Most of the unknowns were not missing entry points. They were calls the
resolver could not place, and each one made every absence claim in its
repository unsupportable. The open sites were concrete shapes:

- PHP: `$this->io->writeProgramStatus()` on a property typed `@var IOInterface`
  or a typed property. Also `$this->config->getSource()->getName()` on a
  declared return type, and `$this->io->writeError()` on an interface with
  several implementers.
- PHP values: `$options['cb']()` on an array that holds no function in this
  scope. Also `$callback(...)` on a parameter whose call sites pass a closure,
  an array callable or a library function name. Also `$response->getBody()` on a
  value returned by library code.
- Python: `open(sys.argv[1]).read()`, `dict(*a, **ka).items()` and
  `result[0].lstrip().startswith(...)`. The parser dropped the call node from
  the chain. Also `cls()` in a `@classmethod`, which is a constructor.
- C: `ops->read(fd)` on a struct field that no assignment points at a repository
  function. That is library code, not an open dispatch.

The resolver's rule is that it may fail to resolve but may not guess (decision
0004). Every change below is evidence from the source: a declared type, an
assignment in the same scope, or a call site. None is a name guess.

## Decision

The resolver follows declared types and scoped evidence. It leaves a site open
only when the evidence says it can reach repository code:

- **PHP declared types.** A property's type hint or `@var` docblock types a
  chain. So does a method's return type hint or `@return` docblock, a
  constructor's `$this->x = $param` assignment, and a PHP 8 promoted
  constructor property (`__construct(private Worker $worker)`). A method the
  declared type does not declare itself is resolved to the classes implementing
  or extending it, and an inherited method is found through the class chain.
  One implementer is one target. Several implementers give the call an edge to
  each. A chain that ends on a type the repository does not declare is library
  code, and every later link on that external type is library code too.
  `new X()` binds to `X::__construct`. A chain the declared types do not place
  — an untyped property, or a method the declared repository type does not
  declare — stays open: the missing edge is the graph's, not an absence in the
  program.
- **Scoped value targets.** Whether a value can hold a function is decided per
  function, class or file module. It is not decided repository-wide.
  `$handlers['run'](...)` is library code unless the same scope puts a function
  into `$handlers` or into a computed key of it. A literal key that no
  assignment writes a function into is library code.
- **Library locals.** A local assigned from a call that resolves to nothing is
  library code when the receiver is library code. Examples are `$client =
  HttpClient::create()`, `$response = $client->send()` and `file =
  Rack::Files.new(...)`. A method called on such a local is external even when
  the repository defines a method of that name.
- **Parameter narrowing.** A call through a parameter is bound from its call
  sites. A closure argument binds to the closure, and only when the argument is
  itself a closure: a closure nested inside another argument (`run(makeHandler(fn))`)
  is not the value the parameter receives. An array callable `[$obj, 'method']`
  or `[$this, 'method']` binds to the method. A string callable (`'perform'`,
  `'Worker::perform'`) binds to the unique repository function or method of
  that name. Zero targets means every site passes library code, so the call is
  external. More than one target gives the call an edge to each. A site passing
  a call or a value the graph cannot see keeps the call open. A site in a test
  path is ignored.
- **C function-pointer fields.** A field call is external when no assignment in
  the repository points the field at a repository function or closure. The
  assignment may go through another field. Otherwise the call stays a call
  through a value.
- **Python chains and `cls()`.** A call node in a chain is kept as `name(…)`.
  The resolver can then tell a library head from a repository one. `cls(...)` in
  a `@classmethod` is a constructor, not a call through a value.

`RESOLVER_VERSION` moves to 19, `PARSER_VERSION` to 16, `RECORD_VERSION` to 8
for the new record fields (`closureArgs`, `callableArgs`, `stringArgs`,
`closureId`, `holdsClosure`, `returnType`, `ParamRec.type`), and
`GRAPH_PROVIDER_VERSION` to 4 because the tracer's answer changed.

## Consequences

- On the 51 alerts left after the test-path filter and the rule pruning and
  tightening the graph resolves 18 (35.3%) and leaves 24 unknown (47.1%).
  Before, it resolved 7 of 136 (5.1%) and left 107 unknown (78.7%). Composer's
  10 `weak-crypto.php` alerts and Sinatra's 2 `deserialization.ruby` alerts
  move from `unknown` to `unreachable`.
- A call through a value that the evidence says cannot hold repository code is
  now external. A repository with a dispatch table no longer answers
  `not_analysed` everywhere for that table alone. A call the evidence says can
  hold repository code stays open. A multi-target call gets an edge to each
  target rather than a single guessed one.
- A declared type that is wrong in the source (a stale `@var`) now produces an
  edge the source claims. The graph follows the declaration, not the runtime.
- An untyped PHP property chain stays open, as it did before. Only a chain the
  declared types place on a repository type or on library code is decided.
- A PHP interface method declared on the interface itself still binds to the
  interface declaration, not to its implementers. That is a separate limitation.

## What would reverse this

A measured case where following a declared type or a call site produced a false
`unreachable` or a false `exploitable` on a real repository. Also a language
whose type declarations are not trustworthy enough to follow.
