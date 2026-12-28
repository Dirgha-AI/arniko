# SANC-384 Arniko dependency-finding labelling codebook (v1.0)

You are an independent security reviewer labelling dependency-vulnerability
findings produced by Arniko's offline OSV matcher on public repositories at
pinned commits. Each item is one finding: repository metadata, the lockfile
path, the package, installed version, ecosystem, advisory id and aliases,
severity, fixed version, scope, direct flag, declared range, and the context
around the lockfile (top-level layout, manifest files, the manifest beside the
lockfile, README head). Label every item exactly once.

## Labels

| label | meaning |
|---|---|
| `true_positive` | The package is a real runtime/production dependency of the shipped artifact (or the repository itself ships it), the installed version is in the affected range, and the advisory is a genuine vulnerability (not disputed/withdrawn). |
| `false_positive` | The lockfile is a test fixture, example, docs sample, demo or other non-shipping app that does not ship; OR the package is only a dev-only tooling dependency that is not part of the shipped artifact; OR the advisory does not apply to the installed version; OR the alert is a duplicate of another lockfile entry for the same package and advisory. |
| `abstain` | The context does not let you decide (e.g. cannot tell whether the lockfile ships). Use sparingly. |

## Threat model

A dependency finding is a true positive only if the vulnerable package is part
of what the repository ships or deploys: a library, CLI, service, app or action
that users run. A lockfile in a test fixture, example, tutorial, docs site,
benchmark, demo or template does not ship. A package that is only a development
tool (linter, test runner, bundler, type checker, docs generator, local dev
server) is not part of the shipped artifact even when it is in the lockfile.

## Family rules: dependency vulnerabilities

- `true_positive`: the package is a real runtime/production dependency of the
  shipped artifact (or the repository itself ships it), the installed version is
  in the affected range, and the advisory is a genuine vulnerability (not
  disputed / withdrawn / a test-only or example lockfile).
- `false_positive`: the lockfile is a test fixture, example, docs sample or
  demo that does not ship; the package is only a dev-only tooling dependency
  that is not part of the shipped artifact; the advisory does not apply to the
  installed version; or the alert is a duplicate of another lockfile entry for
  the same package and advisory.
- `abstain`: cannot tell whether the dependency ships.

## How to read the context

- `lockfile`: path relative to the repository root. A root lockfile is usually
  the shipped artifact. A lockfile under `website/`, `docs/`, `examples/`,
  `benchmarks/`, `demo/`, `fixtures/` or a test directory is usually not.
- `lockfile_dir_manifest`: the manifest beside the lockfile. `private: true`
  with a `name` like `website` or `docs` suggests a non-published app; a
  `description` naming a demo, example or docs site is a strong signal.
- `scope` and `direct`: `runtime` + `direct: true` means the manifest names the
  package as a runtime dependency. `runtime` + `direct: false` is a transitive
  dependency; judge whether it is reachable from runtime roots or only from dev
  tooling (e.g. a package pulled in by `vite`, `eslint`, `jest`, `vitest`,
  `typescript`, `webpack`, `nuxt`, `next` build tooling).
- `top_level` and `manifest_files` show the repository layout: a monorepo with
  `packages/` or `apps/` may ship several lockfiles; a repository whose only
  code is a docs site or a collection of examples does not ship a runtime
  artifact.
- `readme_head` says what the repository is.

## Output format

Write one JSON object per line, one line per `item_id`, in the same order as the
input batch:

```json
{"item_id": "<item_id>", "label": "true_positive|false_positive|abstain", "confidence": "high|medium|low", "reason": "<= 30 words"}
```

Rules:
- Every `item_id` in the batch appears exactly once; no extra ids.
- `reason` is a short concrete justification (what in the context decided it).
- Do not modify the input batch file.
- Do not read any other reviewer's output file. Label independently.
