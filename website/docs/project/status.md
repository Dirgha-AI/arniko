---
title: Release status
sidebar_position: 3
---

# Release status

**Status: Preview.** The source is available today. `@dirgha/arniko` 0.4.0 is
published on npm and tagged `v0.4.0`; 0.4.1 is prepared for the next patch
release.

What is verified, and what is waiting.

## Version

`@dirgha/arniko` 0.3.1 is the latest release published on npm; install it with
`npm install -g @dirgha/arniko`, or install 0.4.1 from the repository as the
quickstart does.

The contract version is `arniko.findings/2`. A major bump is breaking. Inside
one major, changes are additive only.

## What was verified for this documentation

Every claim on this site was checked against the tree at the time the site was
written, and the two checks below are the ones a reader can repeat.

| Check | Result |
|---|---|
| `npx tsc --noEmit` | Clean |
| `npx vitest run` | See CI. The suite is the same one the workflow runs on Node 22 and 24 |
| `pnpm docs:build` | The site builds from a clean checkout |
| `pnpm docs:check` | Register inside limits, every external link answering |
| Scan transcripts | Produced by this build on a four-file fixture |

The suite runs on Linux (`ubuntu-24.04` in CI). On Windows it reports
environmental failures: POSIX shell fixtures, absent scanner binaries and the
JVM tests. WSL2 or a Linux container is the supported path there, and none of
those failures is a product defect.

## What the site is built for

The build targets `dirgha-ai.github.io/arniko`, which is the address GitHub
Pages gives a project published from the public repository. Nothing is served
there today, and the sitemap names the pages that would be.

## Known gaps, in the order they matter

1. **The `$schema` is a URN, not a URL.** Documents carry
   `urn:arniko:findings:2`, because `arniko.dev` is not delegated to this
   project. The schema ships in the repository and a running Arniko serves it at
   `GET /schema/findings/2.json`.
2. **Reachability is one of four in the recorded validation.** One full path, one
   right-function answer and two misses against four known vulnerabilities.
3. **The proof layer covers four CWEs.** Everything else is `inconclusive`.
4. **No single sign-on, no high availability, no hosted tier.** The
   [limits page](/project/limits) states each one.

## Reporting a problem

A security issue goes to `hello@dirgha.ai` and not to a public issue. The
disclosure policy is in [`SECURITY.md`](https://github.com/Dirgha-AI/arniko/blob/main/SECURITY.md).

A defect in the documentation is a defect. If a page claims something the code
does not do, that is worth an issue with the page and the file.
