---
slug: /
title: Overview
sidebar_position: 1
---

# Arniko

Arniko runs security scanners over a codebase and records what each one did. It
gives every finding a state, and the evidence that state requires. When a
scanner fails, it says so instead of reporting zero findings.

That last sentence is the product. Most scanners return an empty list for four
different situations: nothing was found, the tool was missing, the tool crashed,
and the report could not be parsed. Arniko separates all four, and it exits
non-zero when it cannot tell you anything about your code.

## What it does today

- **Runs 37 registered adapters.** They cover source code, secrets, container
  images, infrastructure, model and prompt surfaces, and supply chain. Three
  transports: a scanner CLI on `PATH`, an HTTP service you point it at, and eight
  adapters that run in process.
- **Normalises the output into one document.** Every scan emits
  `arniko.findings/2`, a JSON Schema 2020-12 document. The CLI table, the CLI
  JSON, SARIF, the MCP tools and the `arniko ci` pull request comment are
  projections of that one document.
- **Decides each finding's state from evidence.** Six states, and each one
  carries a citation: `exploitable`, `reachable`, `present`, `unreachable`,
  `not_applicable`, `unknown`.
- **Builds a code graph to answer reachability.** It binds 33 languages, then
  traces a finding back to a route, command or request handler.
- **Runs an executable check before calling anything exploitable.** Four CWE
  templates, a sandboxed run, and a proof record. `arniko scan --prove` runs
  those checks on the findings the graph proved a path to.
- **Reports coverage.** Every requested scanner appears in the output, including
  the ones that did not run, with a finite reason.
- **Writes a CycloneDX 1.6 SBOM** from every ecosystem manifest the tree has,
  with real integrity hashes and the licences it could read.
- **Scores and orders findings.** Severity, reachability, exposure,
  exploitability and asset value multiply into a triage order, with an SLA class
  per finding.

## What it does not do

The release is a scanner and a document. It is not a platform.

<div className="limits">

**No single sign-on.** Access is bearer API keys resolved to a user, an
organisation and a role. There is no SAML, OIDC or SCIM.

**No high availability.** One API process serves scans. There is no leader
election, no shared queue and no replica coordination.

**No hosted public tier.** Nothing is published at a public address. The
licence gate that would govern a hosted deployment is in the code, and the
deployment it describes does not exist yet.

**Reachability covers thirty-three languages.** The core languages are TypeScript,
JavaScript, Python 3, Java, Kotlin, Scala, Go, Ruby, PHP, C, C++, C#, Swift and
Rust. The rest are Bash, Lua, JSON, XML, YAML, HTML, R, Lisp, Clojure, Scheme,
Julia, OCaml, Cairo, Circom, Jsonnet, Solidity, Move, Hack and Dart, with JSX
partial.

**No comparison against another engine.** Arniko wraps detectors that already
exist. `arniko benchmark` scores a corpus of 52 cases against labels this project
wrote: 97.6% of vulnerable cases caught, 44.0% precision, one published miss. The
labels are ours, so it measures how well Arniko finds what Arniko decided a
vulnerability looks like, never how it compares with a rival tool.

</div>

The [limits page](/project/limits) states each of these in full, with the file
that decided it.

## Start here

If you have not run a scan, the [quickstart](/quickstart) takes about five
minutes from a fresh clone. It needs Node 22.13 or newer, pnpm, and one scanner
binary.

If you are integrating, read the [findings contract](/reference/findings-contract)
first. It is the interface, and the rest of the product is projected from it.

If a scan reported something and you want to know why it says `unreachable`,
read [the six states](/concepts/finding-states) and
[reachability](/concepts/reachability). Both pages state where the analysis is
approximate.

## Version

The package is `@dirgha/arniko` at 0.3.1. Install the published release with
`npm install -g @dirgha/arniko`, or install 0.3.1 from the repository as the
quickstart does. The contract version it emits is `arniko.findings/2`.
