# 0040. Public client keys and test fixtures are excluded by context, not by value alone

- **Status:** Accepted
- **Date:** 2026-12-28
- **Governs:** `src/triage/publicClientKeys.ts`, `src/triage/testPaths.ts`, `src/triage/index.ts`, `src/cli.ts`, `src/ci/scan.ts`, `src/ci/rules.ts`, `tests/triage/public-client-keys.test.ts`, `tests/triage/test-paths.test.ts`
- **Decision owner:** Department 3 — Rules and detection

## Context

The spot-check rubric v1.1 (28 December 2026) added a public client-key rule. Public client-side keys are not secrets. Firebase web and Android client API keys ship in every client app by design. Google installed-app and desktop OAuth client secrets are not treated as confidential. Public analytics, maps and CrUX keys are embedded in client bundles.

The rule marks these false positives (policy dependent) unless the key is a server-side or service-account credential, or the repository's own policy treats it as a secret. A test that checks such a key is stripped from a bundle is test code and also a false positive.

The 2.4.0 credential pack already suppresses some publishable keys by value shape: Stripe publishable keys, Supabase anon JWTs with an `anon` keyword, Mapbox public tokens. It cannot tell a Firebase client key from a server-side Google API key by value alone. The Supabase anon denylist entry also missed two sampled keys because the `anon` keyword was not on the line.

The test-path filter (ADR 0034) covers test directories and test file names. Fixture, mock, stub and snapshot files such as `user.fixture.ts`, `__mocks__/api.ts` and `app.test.ts.snap` were not covered.

## Decision

`src/triage/publicClientKeys.ts` classifies a credential finding from the source around it. It excludes the finding as `not_applicable` with the `public-client-key` exclusion only when the context shows a public client key:

- a Google API key in a Firebase web or Android config, `google-services.json`, `GoogleService-Info.plist`, a `firebaseApiKey` field, a public maps, analytics or CrUX client bundle, or a client-side env name;
- a Google OAuth client secret in an installed-app client secret JSON or an installed-app, desktop or CLI OAuth client config. The enclosing object must name the installed-app client; a CLI or desktop path alone is not evidence;
- a Supabase anon JWT whose payload names the Supabase issuer and the `anon` role.

Signals are read from the alert line and the object literal or script block that encloses it, never a window of unrelated lines. An alert line with more than one candidate value stays reported.

A service-account JSON, a web OAuth client, a server-side API key and a Supabase `service_role` JWT stay reported. A context the filter cannot read or decide also stays reported. A finding a policy rule escalated stays reported, so a repository policy that treats a client key as a secret can keep it. `applyRules` in the scan engine and `applyRulesForCi` in the pull-request check share `markPolicyEscalated`, which sets `metadata.policyEscalated` and preserves unrelated metadata.

`src/triage/testPaths.ts` extends the `test-path` exclusion to fixture, mock, stub and snapshot files and to `__mocks__/`, `mocks/` and `__snapshots__/` directories.

`arniko scan` and `arniko ci` apply the public-client-key filter after the test-path and crypto-role filters.

## Consequences

- A public client key is `not_applicable` with the `public-client-key` exclusion named. The count is visible and re-derivable.
- The filter is policy dependent. A repository that treats a client key as a secret can keep it with a policy rule that escalates the finding.
- The filter reads the source file at the finding's path. Image and remote targets have no local tree, so their findings are unchanged.
- It costs a maintained list of client-context patterns per provider. A client idiom not in the list stays reported until the pattern is added.
- Fixture, mock, stub and snapshot files are excluded as `test-path` by default, and `--include-tests` judges them like any other finding.

## What would reverse this

A labelled set where the filter suppresses a server-side or service-account credential. Also a set where the client-context patterns stop matching the providers' idioms and the exclusions are mostly wrong.
