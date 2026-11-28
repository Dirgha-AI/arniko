# The dashboard

`GET /ui` serves the scan list as HTML. `GET /ui/scans/:id` serves one scan: its coverage, its scanner reports, its findings and the evidence behind each one.

The page is rendered by the server that already answers the API. There is no build step, no client framework and no second copy of the data: the list is the scan history the API returns.

The coverage sentence is built from the contract's own wording. `src/coverage/census.ts` calls `analysisLine` and `scannerCoverageSentence` from `src/contract/present.ts`, the functions `coverageLine` uses. It adds the exclusions clause from `metadata.policy` in the same words. Two parts of `coverageLine` do not reach this page, and both are facts a stored scan row does not carry.

The baseline, inline-comment and VEX suppression counts live in the contract document rather than in the scan row.

## Signing in

The dashboard asks for an API key and keeps it in an `HttpOnly`, `SameSite=Strict` cookie scoped to `/ui` for twelve hours. It checks the key against the same authenticator the API uses, so a key that reads `/api/arniko/scans` reads the same scans here and nothing else.

`POST /ui/session` sets the cookie. `POST /ui/logout` clears it. A request may also carry `Authorization: Bearer <key>` instead of the cookie, which is what a scripted reader does.

Both posts carry a token. Every page a form appears on mints `arniko_ui_csrf`, an
`HttpOnly`, `SameSite=Strict` cookie, and puts the same value in a hidden field.
A post whose field does not match the cookie is refused with 403 and the page
that mints a new one. Without it a form on another origin could sign a person
into an account that is not theirs, and every page they then read would be
another tenant's.

The token rotates when a session starts, so a captured form cannot be replayed.

## What the scan list shows

One row per scan, newest first: the target, when it started, its status, its coverage line, and its findings counted by state. Paging is the same keyset cursor the history route uses, so a scan that lands mid-page does not shift the reader's place.

Above the table is a section headed "What this page cannot tell you". It counts the scans whose file census is not recorded, and the scans where no scanner completed. It also counts the scans with a scanner that did not run to completion, the findings whose reachability is unknown, and the findings whose record carries no state. The section is absent only when all five counts are zero.

## What the scan detail shows

The detail page shows the coverage line and the file census grouped by the reason each file was not analysed. It shows one row per scanner with its status, duration, findings and the reason it stopped. The findings are counted by state, and each one has an expandable block.

A scan whose findings a policy rule removed says so. The row reads `No finding; N excluded by policy` and the coverage line carries the rule ids, because the stored rows are the post-policy set. A green zero would report a suppression as a quiet target.

Each finding block carries the state, the analysis answer the state was derived from, and the evidence behind that answer. For a reachable finding that is the graph's own route, hop by hop. For a finding the analysis could not decide it is the graph's refusal and its reason. A finding whose record carries no state says so; it is not shown as `present`.

The page names the moment its evidence describes. Every scan is a statement about one tree at one time, and the footer says which time, so a reader arriving later does not read a five-day-old answer as today's.

## What it does not do

- It does not start scans. `POST /api/arniko/scans` does that.
- It does not re-analyse anything. Every answer on the page was recorded when the scan ran.
- It does not replay the contract document. The document route reports a located finding as `unknown` because the call path a `reachable` state requires is not in the stored row. The dashboard reads the scan's own recorded state and shows the evidence it recorded, and labels the time it was recorded at.
- It does not render a scan that has not finished as a result. A running scan shows its status and no findings verdict.

## The census behind the coverage line

`src/coverage/census.ts` answers one question per scan: how much of the target can this scan speak for.

It counts three things from the scan's own record. The scanners, by what they did. The files, from the `analysisCoverage` record the scan wrote when it finished, so the counts are the ones the analysis produced rather than a second walk.

And the findings, by the state the scan recorded for each. A finding that carries no state is counted as `unstated` rather than folded into a state that would assert a verdict nobody gave.

A census that was never taken is `not_measured` and says why. That covers a record written before the field existed, and a census written by another version of the record. It also covers a census whose groups and indexed count do not add up to the files it saw. The same goes for a census missing a field it counts, and for a target with no source tree.

None of those is rendered as coverage, and none of them throws. `readableCensus` is the one reader every surface uses, so a malformed row answers a gap rather than taking down the page that lists it.

The verdict is one of four: `analysed`, `partial`, `nothing_analysed` or `not_measured`. `nothing_analysed` outranks the others, because a scan where no scanner completed has no answer about the target whatever its census says.

## Tests

```bash
pnpm vitest run tests/coverage/census.test.ts tests/api-ui.test.ts \
  tests/orchestrator-analysis-census.test.ts
```
