---
title: Contributing
sidebar_position: 2
---

# Contributing

Read [`CONTRIBUTING.md`](https://github.com/Dirgha-AI/arniko/blob/main/CONTRIBUTING.md)
and sign the [CLA](https://github.com/Dirgha-AI/arniko/blob/main/CLA.md).

## The three gates

Work is done when three things are on the record. A branch that is green locally
has passed the first one and nothing else.

1. **Tests.** Every new behaviour has a test, and that test fails against the code
   before the change. A test that passes on the pre-fix code is not evidence.
2. **An adversarial audit, by the author, against the author's own work.** Assume
   the change is wrong and go looking for the failure classes this repository has
   already shipped:
   - a failed analysis reading as a clean one;
   - a state the evidence does not support;
   - a cache that was not invalidated;
   - a claim in the pull request that no command backs;
   - a test that would pass if the fix were reverted.
3. **A review by an agent or person who did not write the change.** Its findings
   are fixed or rebutted with a reason. Neither is dropped in silence.

When a gate could not be run — no CI, no reviewer — the report says so rather
than implying it passed.

## Adding a scanner adapter

An adapter is a class plus a registry entry. The class parses the tool's report
and throws on anything it cannot read. The entry declares the transport, the
licence and the tool's own output signals.

`BaseScanner` owns `run`, which handles timing, the skip path and the result
shape. A subclass supplies three members:

```ts
// src/scanners/myTool.ts
import { BaseScanner } from './baseScanner.js';
import type { ScanResult, ScanTarget } from '../types/index.js';

export class MyToolScanner extends BaseScanner {
  protected get binaryName(): string {
    return (this.config.binary as string | undefined) ?? 'my-tool';
  }

  protected get versionFlag(): string {
    return '--version';
  }

  protected async executeScan(
    scanId: string,
    target: ScanTarget,
    startTime: number,
  ): Promise<ScanResult> {
    // Read the tool's report through runTool(), then map it to findings.
    // Throw on anything that does not parse: the wrapper turns the throw into
    // a parse_error rather than an empty findings list.
  }
}
```

The registry entry is the part that matters. It is where
`src/scanners/execution.ts` decides what "nothing found" means for every adapter.
The signals you declare there drive that decision, so a new adapter inherits the
false-clean rules instead of inventing its own.

`tests/scanners/false-clean-contract.test.ts` drives every registered CLI adapter
through an empty report, an unparseable one, a lost report, a timeout and a
signalled stop. A new registration is covered as soon as it is added.

## The documentation site

The site lives in `website/` and builds from the repository.

```bash
pnpm docs:build     # install into website/, then build
pnpm docs:serve     # serve the built site
pnpm docs:check     # sentence register and external links
```

`pnpm docs:check` runs the two checks this site is held to.

**Register.** `scripts/register.mjs` measures median sentence length and its 90th
percentile, over the corpus and over every page.
Published documentation runs a median near 14 to 16 words and a 90th percentile
under about 30. Marketing copy runs 95 to 117 at that percentile.

The check holds both the corpus and each measured page under 20 at the median and
30 at the 90th percentile, and prints both numbers.

**Links.** `scripts/check-links.mjs` fetches every external URL in the pages and
in `README.md`, including the ones written in backticks and in shell or text
fences. A 404 or 410 fails the run. Any other failure is retried once after two
seconds, and 429, 502, 503 and 504 are the statuses that reach that retry.

A 403 or 429 is reported and does not fail, because a host refusing a scripted
request is not a dead link. A host
the documentation names as an identifier rather than an address is skipped with
its reason, and every skip is printed on each run.

Both checks read the source, not the built output, so a broken link fails before
anything is published.

## Credits

Arniko is written and maintained by Salik Shah.

Sabin Ranjit builds and reviews the verification harness — the proof layer that
decides when a finding may be called exploitable.

The LLM vulnerability taxonomy and several attack primitives trace to
[DeepTeam](https://github.com/confident-ai/deepteam) by Confident AI
(Apache-2.0). Full attribution is in
[`NOTICE`](https://github.com/Dirgha-AI/arniko/blob/main/NOTICE).
