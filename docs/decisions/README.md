# Decision records

A decision record is how this repository remembers why something is the way it
is. It is written when a choice would otherwise be re-opened by the next agent.
It is written **before** the code that depends on it, so the code cites a reason
rather than a preference.

## Read this first

The index below is ordered by number. The `Governs:` column names modules, not
topics, so you can find the decisions that bind the directory you are about to
touch. Read every record whose `Governs:` line names your module before you
design anything.

| # | Decision | Governs | Status |
|---|---|---|---|
| [0001](0001-one-findings-contract.md) | One findings contract for every surface | `src/contract/`, `src/exporters/`, `src/mcp/`, `src/cli.ts` | Accepted |
| [0002](0002-failed-analysis-is-never-clean.md) | A failed analysis is never a clean one | `src/scanners/`, `src/orchestrator.ts`, `src/cli.ts`, `src/mcp/` | Accepted |
| [0003](0003-exploitable-requires-execution.md) | `exploitable` requires execution | `src/verify/`, `src/judge/`, `src/contract/` | Accepted |
| [0004](0004-reachability-is-a-state-with-a-path.md) | Reachability is a state with a path, not an absence claim | `src/graph/`, `src/judge/`, `src/scoring/` | Accepted |
| [0005](0005-risk-is-decomposable.md) | Risk is decomposable and never a bare number | `src/scoring/`, `src/contract/` | Accepted |
| [0006](0006-exposure-is-measured-not-assumed.md) | Exposure is measured from manifests, and unknown is 0.5 | `src/context/`, `src/scoring/` | Accepted |
| [0007](0007-licence-gates-the-run.md) | A licence gates the run, not the adapter | `src/scanners/`, `NOTICE` | Accepted |
| [0008](0008-determinism-is-the-output.md) | Determinism is a property of the output | `src/contract/`, `src/graph/`, `src/orchestrator.ts` | Accepted |
| [0009](0009-local-gate-is-the-record.md) | The local gate and the local forge are the record | `scripts/`, `docs/testing.md`, `src/ci/` | Accepted |
| [0010](0010-no-restructure-before-v0.3.0.md) | No restructuring before the v0.3.0 pilot lands | all of `src/` | Accepted |
| [0011](0011-memory-lives-in-the-repository.md) | Agent memory lives in the repository | `AGENTS.md`, `docs/`, `src/*/AGENTS.md` | Accepted |
| [0012](0012-a-filtered-scan-records-its-policy.md) | A filtered scan records its policy | `src/contract/`, `src/detectors/`, `src/orchestrator.ts` | Accepted |
| [0013](0013-the-contract-identifier-is-a-urn.md) | The contract identifier is a URN, and may move inside a major | `src/contract/`, `schema/`, `src/app.ts`, `docs/contract.md` | Accepted |
| [0014](0014-reachability-applies-to-code-path-findings.md) | Reachability applies to code-path findings; presence without a location is its own support | `src/graph/`, `src/judge/`, `src/contract/`, `src/cli.ts`, `docs/contract.md` | Accepted |
| [0015](0015-a-finding-is-its-rule-and-its-location.md) | A finding is identified by its rule and its location, not by the pack that reported it | `src/scanners/`, `src/types/index.ts`, `src/orchestrator.ts`, `src/contract/`, `schema/findings-2.schema.json`, `docs/rules.md`, `docs/contract.md` | Accepted |
| [0016](0016-a-served-scan-reports-what-it-examined.md) | A served scan reports what it examined, in a field that can be null | `src/api/`, `src/operator/`, `src/orchestrator.ts`, `deploy/operator/` | Accepted |
| [0017](0017-an-editor-shows-what-the-analysis-saw.md) | An editor shows what the analysis saw, or says it did not see | `src/lsp/`, `src/cli.ts`, `editors/`, `docs/lsp.md` | Accepted |
| [0018](0018-evidence-has-a-lifetime.md) | Evidence has a lifetime, and a surface must say when its was gathered | `src/lsp/`, `src/ci/`, `src/api/`, `src/operator/`, `src/exporters/`, `docs/lsp.md` | Accepted |
| [0019](0019-a-conformance-tool-is-tested-against-broken-checks.md) | A conformance tool is tested against checks that are wrong | `src/extensions/`, `tests/extensions/`, `docs/extensions.md` | Accepted |
| [0020](0020-an-adapter-reads-a-machine-format.md) | An adapter reads a machine format, and a parse it cannot finish is a failed read | `src/scanners/`, `src/secrets/`, `docs/secrets.md` | Accepted |
| [0021](0021-a-rule-verdict-is-not-the-engines.md) | A rule verdict is not the engine's own verdict | `src/rules/`, `docs/rule-packs.md` | Accepted |
| [0022](0022-an-unread-fixture-is-not-silence.md) | An unread fixture is not silence | `src/rules/`, `docs/rule-packs.md` | Accepted |
| [0023](0023-a-pack-is-content-addressed.md) | A pack is content-addressed, so a comment is a change to a published number | `benchmark/rules/`, `rules/`, `benchmark/suites/`, `src/benchmark/`, `docs/benchmark-report.md` | Accepted |
| [0024](0024-a-concluded-field-is-only-as-good-as-the-file-it-names.md) | A concluded field is only as good as the file it names | `src/knowledge/`, `data/`, `DATA-LICENCE.md` | Accepted |
| [0025](0025-an-unenforceable-sandbox-is-not-available.md) | A sandbox that cannot enforce its limits is not available | `src/verify/` | Accepted |
| [0026](0026-an-inconclusive-record-keeps-its-answer.md) | An inconclusive record keeps the answer it already asked for | `src/verify/` | Accepted |
| [0027](0027-upstream-rule-sets-stay-opt-in.md) | Upstream rule sets stay opt-in, and the Python gap is closed with rules we own | `benchmark/suites/`, `rules/`, `docs/rules.md` | Accepted |
| [0028](0028-express-next-is-the-router.md) | Express's `next` is a call into the router, not a call through a value | `src/graph/` | Proposed |
| [0029](0029-aggregation-history-is-append-only.md) | The aggregation history is an append-only JSONL file, and a suppressed finding stays in it | `src/aggregate/`, `tests/aggregate/` | Accepted |
| [0030](0030-air-gapped-bundle.md) | An air-gapped bundle is signed, self-describing, and refuses an unpinned key | `src/bundle/`, `docs/enterprise-bundle.md`, `INSTALL-OFFLINE.md`, `scripts/pack-offline.sh` | Accepted |
| [0031](0031-an-unread-licence-is-not-permission.md) | An unread licence is not permission, and the policy decides | `src/compliance/license/`, `docs/license-compliance.md`, `src/cli.ts` | Accepted |
| [0032](0032-a-conformance-annex-is-evidence-not-certification.md) | A conformance annex is an evidence mapping, not a certification | `src/compliance/annex/`, `tests/compliance/annex.test.ts`, `tests/compliance/cli-annex.test.ts`, `docs/annex.md`, `.github/workflows/annex.yml` | Accepted |
| [0033](0033-unknown-is-not-a-default.md) | An absent version or licence is unknown, never a default | `crates/dtrack-rs/`, `crates/arniko-vex-node/`, `src/compliance/sbom/`, `src/vex/` | Accepted |
| [0034](0034-test-and-fixture-paths-are-excluded-by-default.md) | Test and fixture paths are excluded by default, and the count is shown | `src/triage/testPaths.ts`, `src/triage/index.ts`, `src/cli.ts`, `src/ci/scan.ts`, `tests/triage/test-paths.test.ts` | Accepted |
| [0035](0035-reachability-resolves-declared-types-and-call-sites.md) | Reachability resolves declared types, scoped values and call sites, and leaves the rest open | `src/graph/build.ts`, `src/graph/parse/php.ts`, `src/graph/parse/python.ts`, `src/graph/parse/ruby.ts`, `src/graph/parse/typescript.ts`, `src/graph/trace.ts`, `src/graph/types.ts`, `src/graph/indexer.ts`, `tests/graph/php-resolution.test.ts`, `tests/graph/python-chain.test.ts`, `tests/graph/c-fields.test.ts` | Accepted |
| [0036](0036-rule-pruning-and-tightening-after-the-corpus-studies.md) | Rule pruning and tightening after the 32- and 101-repository studies | `rules/first-party/python.yml`, `rules/first-party/javascript.yml`, `rules/first-party/java.yml`, `rules/first-party/php.yml`, `rules/python-web/python-web.yml`, `benchmark/suites/`, `docs/rule-matrix.md` | Accepted |
| [0037](0037-crypto-role-context-filter.md) | A weak-crypto finding is excluded only when the context shows a non-security role | `src/triage/cryptoRole.ts`, `src/triage/index.ts`, `src/cli.ts`, `src/ci/scan.ts`, `rules/first-party/javascript.yml` | Accepted |
| [0038](0038-coverage-gap-classes-are-first-party-rules.md) | The coverage-gap classes are first-party rules scoped to the language that has them | `rules/first-party/python.yml`, `rules/first-party/javascript.yml`, `rules/first-party/yaml.yml`, `rules/first-party/html.yml`, `src/scanners/ruleSources.ts`, `tests/scanners/sast-coverage-rules.test.ts`, `benchmark/rules/fixtures/`, `benchmark/suites/owasp-python.json`, `docs/rule-matrix.md` | Accepted |
| [0039](0039-dependency-scanning-in-the-default-install.md) | Dependency scanning is part of the default install, against a bundled OSV snapshot | `src/dependencies/`, `src/scanners/dependencies.ts`, `src/cli.ts`, `src/ci/scan.ts`, `src/api/routes.ts`, `src/mcp/tools.ts`, `scripts/build-advisory-snapshot.ts`, `data/advisories/`, `docs/dependencies.md`, `NOTICE`, `DATA-LICENCE.md` | Accepted |
| [0040](0040-public-client-key-and-test-fixture-filters.md) | Public client keys and test fixtures are excluded by context, not by value alone | `src/triage/publicClientKeys.ts`, `src/triage/testPaths.ts`, `src/triage/index.ts`, `src/cli.ts`, `src/ci/scan.ts`, `src/ci/rules.ts`, `tests/triage/public-client-keys.test.ts`, `tests/triage/test-paths.test.ts` | Accepted |
| [0041](0041-ci-templates-are-generated-by-a-command.md) | CI templates are generated by a command, one provider at a time | `src/ci/templates/`, `src/ci/github-action.ts`, `src/cli.ts`, `docs/ci.md`, `tests/ci/` | Accepted |
| [0042](0042-local-deliberation-is-an-observation.md) | Local deliberation over imported findings is an observation, not a closure | `src/triage/`, `src/audit/`, `tests/triage/deliberation.test.ts` | Accepted |
| [0043](0043-native-rule-collection.md) | A rule collection is a native document, not an imported rule format | `src/extensions/`, `tests/extensions/`, `docs/extensions.md` | Accepted |
| [0044](0044-target-selection-is-one-native-contract.md) | Target selection is one native contract before any scanner reads a file | `src/cli/targets.ts`, `src/cli.ts`, `src/secrets/detect.ts`, `src/iac/scan.ts`, `src/scanners/opengrep.ts`, `tests/cli-targets.test.ts` | Accepted |
| [0045](0045-rule-selection-and-validation-are-native.md) | Rule selection and validation are native CLI behavior | `src/rules/validate.ts`, `src/cli.ts`, `src/scanners/opengrep.ts`, `src/iac/scan.ts`, `src/secrets/index.ts`, `src/orchestrator.ts`, `tests/cli-rules.test.ts` | Accepted |
| [0046](0046-cli-invocation-error-suppression-and-log-lists.md) | CLI invocation, error suppression and log lists are native behavior | `src/cli.ts`, `src/cli/logList.ts`, `src/versionCheck.ts`, `src/rules/cli.ts`, `src/ci/summary.ts`, `tests/cli-contract.test.ts` | Accepted |
| [0047](0047-per-check-paths-and-target-size-extension-controls.md) | Per-check paths and target size, extension and language controls | `src/extensions/spec.ts`, `src/extensions/engine.ts`, `src/cli/targets.ts`, `src/cli.ts`, `src/scanners/opengrep.ts`, `tests/cli-target-scope.test.ts` | Accepted |
| [0048](0048-one-evidence-envelope-and-projections.md) | One evidence envelope, thirteen sections, deterministic projections | `src/report/`, `schema/evidence-1.schema.json`, `tests/contract/evidence.test.ts`, `docs/enterprise-report.md` | Accepted |
| [0049](0049-native-finding-views-are-local.md) | Native finding views are local and evidence-preserving | `src/triage/findingTime.ts`, `tests/triage/findingTime.test.ts`, `docs/finding-time.md` | Accepted |
| [0050](0050-confidence-filter-is-explicit-metadata.md) | Confidence filtering uses explicit rule-author metadata | `src/triage/confidenceFilter.ts`, `tests/triage/confidenceFilter.test.ts`, `docs/finding-confidence.md` | Accepted |
| [0051](0051-category-filter-is-metadata.md) | Finding category filtering reads explicit metadata | `src/triage/categoryFilter.ts`, `src/index.ts`, `tests/triage/categoryFilter.test.ts`, `tests/triage/categoryFilter.exports.test.ts`, `docs/finding-categories.md` | Accepted |
| [0052](0052-code-lifecycle-is-workflow-context.md) | Code lifecycle is workflow context | `src/triage/codeLifecycle.ts`, `tests/triage/codeLifecycle.test.ts`, `docs/finding-lifecycle.md` | Accepted |
| [0053](0053-language-identity-and-maturity.md) | Language identity is one mapping, and maturity is a declared capability set | `src/graph/language-identity.ts`, `src/graph/language-maturity.ts`, `src/graph/cli.ts`, `docs/languages.md`, `tests/graph/language-identity.test.ts`, `tests/graph/language-maturity.test.ts` | Accepted |
| [0054](0054-rule-filters-are-local.md) | Rule and ruleset filters are local and evidence-preserving | `src/triage/ruleFilter.ts`, `tests/triage/ruleFilter.test.ts`, `docs/finding-rule-filters.md` | Accepted |
| [0055](0055-local-target-ignore-and-default-exclusions.md) | Local target ignore files and default exclusions are one declared contract | `src/cli/targets.ts`, `src/cli/AGENTS.md`, `tests/cli-targets.test.ts`, `tests/cli-target-ignore-contract.test.ts`, `docs/target-selection.md` | Accepted |
| [0056](0056-scan-metrics-are-opt-in-and-aggregate.md) | Scan metrics are opt-in aggregates over the completed scan document | `src/cli/metrics.ts`, `src/cli.ts`, `docs/metrics.md`, `tests/cli-metrics.test.ts` | Accepted |
| [0057](0057-ci-baseline-resolution-and-failure-policy.md) | CI baseline selection verifies the fork point and preserves discovery limits | `src/ci/`, `src/cli/`, `src/cli.ts`, `tests/ci/`, `tests/cli/`, `docs/ci.md` | Accepted |

| [0058](0058-finding-presentation-is-local.md) | Finding presentation is local grouping and ordering | `src/triage/findingPresentation.ts`, `src/index.ts`, `tests/triage/findingPresentation.test.ts`, `docs/finding-presentation.md` | Accepted |
| [0059](0059-evidence-surfaces-are-explicit.md) | Local and connected evidence surfaces are explicit | `src/triage/evidenceBoundary.ts`, `src/triage/index.ts`, `tests/triage/evidenceBoundary.test.ts` | Accepted |
| [0060](0060-taint-suppression-requires-source-path-evidence.md) | Taint suppression requires source-path evidence for each finding | `src/triage/taintSuppressionLimit.ts`, `src/triage/index.ts`, `src/index.ts`, `tests/triage/taintSuppressionLimit.test.ts`, `docs/taint-suppression-limitation.md` | Accepted |
| [0061](0061-bounded-external-comment-syntax.md) | External compatibility comments have a bounded syntax | `src/triage/externalComments.ts`, `tests/triage/externalComments.test.ts`, `docs/external-comment-syntax.md` | Accepted |
| [0062](0062-inline-suppression-placement.md) | Source-line annotations place exclusions by exact comment evidence | `src/contract/inlinePlacement.ts`, `tests/contract/inlinePlacement.test.ts`, `docs/inline-suppression-placement.md` | Accepted |
| [0063](0063-ci-execution-outcome-suppression.md) | CI execution outcomes are distinct from findings and coverage; suppression is reported | `src/ci/`, `src/scanners/`, `src/orchestrator.ts`, `src/cli.ts`, `docs/ci.md` | Accepted |

| [0064](0064-move-core-reader.md) | One deterministic Move reader and identity, bounded local binding and dialect evidence | `src/graph/`, `src/graph/parse/` | Accepted |
| [0065](0065-sui-declaration-evidence.md) | Sui visibility and abilities remain literal, local evidence | `src/graph/`, `src/graph/parse/` | Accepted |

## Writing one

1. Copy `TEMPLATE.md` to `NNNN-<slug>.md`, where `NNNN` is the next number.
2. Fill `Status`, `Date`, `Governs` and the decision owner. `Governs` names
   repository paths in backticks; the structural test reads them.
3. Write the **Context** as the facts that forced a choice, with file and line
   where the fact is in code. Write the **Decision** in one paragraph a future
   agent can apply without reading the discussion. Write the **Consequences** as
   what is now allowed, what is now forbidden, and what it costs.
4. Add the row to the index above, in number order.
5. Add the record in the same commit as the code that depends on it.

## The rules of the record

- **Accepted records are immutable.** To change a decision, write a new record
  that supersedes it and set the old one's `Status` to `Superseded by NNNN`. A
  decision that silently changes is the drift this system exists to prevent.
- **One decision per record.** If a paragraph needs "and also", it is two
  records.
- **A record cites evidence, not authority.** "Measured at 54.7% binding
  capacity" beats "we decided this was better".
- **A record says what would reverse it.** Without that, a decision cannot be
  revisited when the facts change.
- **No status reports.** What is in flight belongs in the captain drive, not
  here. A record that needs weekly editing is not a decision.

`tests/docs/agent-system.test.ts` fails when a record is missing a required
field, is not indexed, or governs a path that does not exist.
