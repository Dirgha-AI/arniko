---
title: What is not included
sidebar_position: 1
---

# What is not included

Every page on this site says what the software does. This page says what it does
not do, so that a reader does not have to infer an absence from a silence.

## Deployment and operations

**No single sign-on.** A credential is an API key issued by this deployment. There
is no SAML, OIDC or SCIM, no browser session and no user directory integration.
`src/auth/` contains the authenticator, the key store and the role model, and
nothing else.

**No high availability.** One API process serves scans. There is no leader
election, no shared work queue and no replica coordination. `src/app.ts` builds
one Hono app, and the queue lives in the orchestrator's memory.

**No hosted public tier.** Nothing is served at a public address. `package.json`
names `@dirgha/arniko` 0.4.0, which is prepared and not yet tagged; 0.3.1 is the latest npm release. The site you are reading
is built from the repository and is not published either.

**No managed service.** The licence gate in `src/scanners/licensing.ts` reads
`ARNIKO_DEPLOYMENT=hosted` and refuses scanners whose terms forbid hosted use.
That gate exists for a deployment that does not exist yet.

## Analysis

**Reachability covers thirty-three languages.** The core languages are TypeScript,
JavaScript, Python 3, Java, Kotlin, Scala, Go, Ruby, PHP, C, C++, C#, Swift and
Rust. The rest are Bash, Lua, JSON, XML, YAML, HTML, R, Lisp, Clojure, Scheme,
Julia, OCaml, Cairo, Circom, Jsonnet, Solidity, Move, Hack and Dart, with JSX
partial.
`src/graph/languages.ts` lists them and nothing else selects a parser. Rust call
graphs read `crate::` paths, `impl` methods, and the handler declarations of
Actix, Axum, Rocket, Warp and Tonic.

**C and C++ reachability stops at three places.** A lifetime defect has no sink
kind. That covers use after free and double free. A name match cannot supply an
object's lifetime, so a scanner's CWE-416 finding is `present`.

The functions `fgets`, `getline` and `fscanf` name their stream, so the graph
cannot say the read came from `stdin` and does not count one as an entry point. A
callback whose address arrives through a parameter stops at `reachable`. The
argument reaches the parameter, and the call the parameter makes is not followed
back to the function that was passed.

A method defined outside its class body is treated as public, because its access
section is in another file. In a library that makes an extra entry rather than a
missing one.

A declaration that passes arguments to a constructor, `Box b(arg);`, is the most
vexing parse. C++ itself declares a function there, so the graph records one and a
call on `b` stays unknown. `Box b;` and `Box b = Box(arg);` are read as the object
they build.

In a tree with no `main`, every symbol with external
linkage is an entry, because the program that calls a library is not in the
tree. Those entries carry no attacker data, so a sink inside one is `reachable`
and never `exploitable` on the strength of the export alone.

**JSX is partial.** A `.tsx` file is parsed with the TypeScript grammar, so JSX
regions raise parse errors and calls inside JSX are not followed. The rest of the
file is analysed and the parse-error count is reported.

**Java entry points are what the parser can see.** Spring MVC and JAX-RS
mappings, servlet methods, and `public static void main(String[] args)`. A
worker started by a framework hook, a plugin loader or a message consumer is not
an entry point, so a sink reached only that way counts as unreachable.

**Ruby entry points are what the parser can see.** A route written as a call is
an entry point. That covers `get '/x' do … end` in Sinatra and
`get '/x', to: 'users#show'` in a Rails routes file. So is every public method
of a class named like a controller that inherits from `ApplicationController`.

A job enqueued by name, a method reached through `send`, and a route registered
by a DSL macro are not entry points. A sink reached only that way counts as
unreachable. The exception is `send` and `call_user_func` with a value, which
the graph records as a call it cannot follow and answers `unknown` instead.

**PHP entry points are what the parser can see.** A registration by
`Route::get(...)` or `$app->get(...)` is an entry point, and so is a file whose
top-level code reads a request superglobal or `$argv`. That file is the script a
server or a shell runs. Nginx's `fastcgi_param` mapping and a framework's own
router convention are not modelled, and `$_SERVER` is not read as a source, so a
header taken from it is missed.

**The proof layer covers four CWEs.** CWE-89, CWE-78, CWE-22 and CWE-95, with
templates for vitest, jest and pytest. Every other CWE returns `inconclusive`
with the CWE named.

**The graph does not model persistence.** A value written to a database, a queue
or a file and read back on a later request is out of reach. This is the largest
source of false negatives in the recorded validation.

**No points-to analysis.** Taint follows member paths, not heap objects.

**Twenty-nine of the thirty-seven adapters need something you must provide.**
Twenty-one need a binary on `PATH`, eight call a service or a provider endpoint,
and eight run inside Arniko. A scan in a bare container reports almost every
adapter `skipped`.

## Claims this release does not make

**No comparison against another engine.** Arniko runs detection engines that
already exist. `arniko benchmark` scores a labelled corpus of 52 cases against
its own labels: 97.6% of vulnerable cases caught at product level, 44.0%
precision, 1 published miss.

Those labels are written by this project, so the figure measures Arniko against
its own definition of a vulnerability as much as against its detection. The figure
is not comparable with an external suite.

No run compares Arniko's findings with any other engine's
on the same cases, and none is claimed. What the
product claims is that its output states what it did and did not examine.

**No compliance certification.** Control mappings from a finding to SOC 2, ISO
27001 Annex A, PCI DSS v4.0, NIS2 Article 21, IEC 62443-4-2 and NIST SP 800-53
Rev. 5 are review aids.

They are data in `src/compliance/control-mappings.ts`.
No scan reports a compliance status, and `arniko compliance` states which
scanners failed or never ran before it lists any control.

**No SLSA level.** No build-provenance pipeline ships here, so no SLSA level is
claimed, and the `slsa-model` adapter records an artifact's own hash and whatever
build metadata the model's `config.json` states. The Rust VEX engine in
`crates/dtrack-rs` does sign a CSAF 2.0 VEX document with ed25519, using a key
derived from a seed the caller supplies. A VEX statement about a vulnerability is
not a build attestation, and nothing in this repository turns one into the
other.

**No published schema URL.** Every document names `urn:arniko:findings:2` in its
`$schema` field. A URN identifies the contract without claiming an address, which
is the true statement: `arniko.dev` is not delegated to this project. The bytes
are `schema/findings-2.schema.json` in the repository, and a running Arniko
serves them at `GET /schema/findings/2.json`.

**No SBOM tool over MCP.** The MCP server exposes four tools and none of them
generates an SBOM. A tool that answered with an empty component list would read
as a clean supply chain.

## Where the numbers on this site come from

Two kinds of figure appear here.

- **Captured output.** The scan transcripts were produced by the build in this
  repository, with colour stripped. Nothing in them is hand-edited.
- **Recorded measurements.** The reachability figures come from
  `src/graph/README.md`, which names the repository, the revision and the
  command for each one. They describe two open-source codebases, not your
  codebase.
- **The benchmark.** The detection figures come from `docs/benchmark-report.md`,
  which `arniko benchmark` writes. It names its corpus hash, its engine version
  and the date of the run, and it publishes its nine misses by case name.

No figure on this site is an estimate presented as a measurement. The cost
preview, which is an estimate, says so in its own output.
