# 0040. Every CI provider gets a generated template

- **Status:** Accepted
- **Date:** 2026-12-27
- **Governs:** `src/ci/`, `src/cli.ts`, `docs/ci.md`
- **Decision owner:** Department 7 — Release and distribution

## Context

The repository generated a GitHub Actions workflow and a GitLab CI pipeline
(`src/ci/github-action.ts`). The peer CLI documents templates for GitHub,
GitLab, Bitbucket, Azure and pre-commit. A customer on Bitbucket, Azure, Jenkins
or CircleCI had to write the install and gate steps by hand. The install is easy
to get wrong: an unpinned `npm i -g` installs whatever `latest` happens to be.

## Decision

`src/ci/providers.ts` generates Bitbucket Pipelines, Azure Pipelines, Jenkins and
CircleCI templates beside the GitHub and GitLab ones. All six come from the same
pinned release constants. `arniko ci --template <provider>` prints any of the
six and exits 0. An unknown provider or a missing value is a usage error. Every
template runs `arniko ci` against the pull request's base and head. It checks
the tarball sha256 before npm sees it. It requires `ARNIKO_TARBALL_URL` rather
than hardcoding a URL to an unpublished release.

## Consequences

- A customer on any of the six providers pastes a template that installs the
  pinned tarball and runs the same gate.
- One set of release constants feeds every template. A version bump moves all
  of them together.
- The tests parse each YAML template. A broken indentation fails the gate.
- `--tools` and `--fail-on` reach the template. A schedule is GitHub and GitLab
  only, because the other providers express it differently.

## What would reverse this

A provider that needs a different gate command, or a release that publishes a
stable URL so the `ARNIKO_TARBALL_URL` requirement can become a default.
