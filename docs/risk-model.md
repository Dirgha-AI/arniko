# Risk, SLA classes and the cost preview

A finding's risk is a product of independent factors. Each factor is either
measured or explicitly unknown:

```
risk = base × reachability × exposure × exploitability × asset value
```

`base` is measured severity on a 0..10 scale. It is a CVSS score when an adapter
parsed one; otherwise it is the representative score of the normalised severity
band.

The four context factors say whether an attacker can reach the code, and whether the code is
deployed where an attacker can talk to it. They also say whether exploitation is
known, and what the owner says the asset is worth.

Every result carries the factors, their provenance and the evidence behind them.
A reader can see why a finding is P1 and not P0. A bare number is not produced
anywhere in the pipeline.

The model lives in `src/scoring/`:

| File | What it holds |
|---|---|
| `factors.ts` | the bands, the provenance vocabulary and the resolver |
| `sla.ts` | the class table, the class rule and deadlines |
| `risk.ts` | the product, the scan aggregate and ordering |
| `reachability.ts` | the provider interface the code graph will implement |
| `exposure.ts` | exposure from deployment descriptors |

## The factors

| Factor | Value | Meaning | Provenance | Source |
|---|---|---|---|---|
| **base** | 9.5 / 7.5 / 5.5 / 2.5 / 0.5 | critical / high / medium / low / info band | measured | `adapter-severity` |
| | 0..10 | a measured CVSS v3 score | measured | `cvss` |
| | 0..10 | the CVE's CVSS as NVD carries it, when the adapter scored none | measured | `nvd` |
| **reachability** | 1.0 | exploitable: an executable proof exists | measured | `proof` |
| | 0.8 | reachable: the code graph found a path | measured | `graph` |
| | 0.4 | present: a scanner reported it, no path analysis | measured | `scanner` |
| | 0.1 | unreachable: analysis found no path | measured | `graph` |
| **exposure** | 1.0 | internet-facing | measured | `deployment` |
| | 0.7 | internal, authenticated | measured | `deployment` |
| | 0.4 | internal, no auth boundary | measured | `deployment` |
| | 0.1 | no deployment found | measured | `deployment` |
| **exploitability** | 1.0 | known exploited (CISA KEV) | measured | `kev` |
| | 0.8 | EPSS ≥ 0.1 | measured | `epss` |
| | 0.3 | read the feeds, and neither lists it | measured | `exploit-feed` |
| | 0.5 | no readable feed snapshot | **assumed** | `unknown` |
| **asset value** | 1.0 | production | configured | `asset-inventory` |
| | 0.4 | staging | configured | `asset-inventory` |
| | 0.1 | scratch | configured | `asset-inventory` |
| *any factor* | 0.5 | nobody measured it | **assumed** | `unknown` |

Provenance is one of three words:

- **measured** — a scanner, a code graph, a deployment manifest or an exploit
  feed produced the number. The factor names which one.
- **configured** — the owner declared it. Asset value is always configured. A
  bare number in a declared context is treated as configured, because a value
  someone typed is a decision rather than a measurement.
- **assumed** — nobody measured it, so the factor is 0.5 and `uncertain` is set on
  the result.

Two rules keep it honest. An assumed factor is 0.5, never 0 and never 1.
Uncertainty therefore reads as neither safety nor certainty.

A measured factor is never 0 either: "unreachable" and "no deployment found" are
priced at 0.1. A zero product cannot be decomposed back into the factor that
zeroed it. A scored finding therefore never reports a risk of 0.

## Reachability is a provider

The code graph is a separate piece of work, so scoring asks a provider instead of
reading a graph:

```ts
export interface ReachabilityProvider {
  readonly name: string;
  resolve(input: ReachabilityInput): ReachabilityVerdict;
}
```

Reachability comes from the code graph. A scan probes it once, before scoring,
and keeps the answers with the scan record (`src/scoring/reachabilityCapture.ts`).
Scoring then reads them back through `capturedReachability`, a synchronous
provider over answers already in hand.

The graph answers asynchronously, because it may index the target on the first
question it is asked. Scoring runs over a finished finding set.

The four answers map onto the factor like this:

| Graph answer | Meaning | Factor |
|---|---|---|
| `exploitable` | a value path from an entry point to the sink was proven | 1.0, source `proof` |
| `reachable` | an entry point reaches the function holding the finding | 0.8, source `graph` |
| `unreachable` | the analysis walked the code and found no entry point | 0.1, source `graph` |
| `unknown` | the graph was not opened, errored, or came back inconclusive | 0.5, **assumed** |

A refusal never becomes `unreachable`. A graph that did not run, a file it could
not parse, and an inconclusive analysis are all `unknown`, and the factor's
evidence carries the reason. Every verdict carries the graph's own words, and a
proven path carries the hops that made it provable:

```ts
const snapshot = await captureReachability(graphProvider, findings);
const risk = findingRisk(finding, { reachability: capturedReachability(snapshot) });
// reachability: { value: 1, provenance: 'measured', source: 'proof',
//   evidence: 'graph: a value path … ; path: POST /run (src/app.ts:6) → exec (src/app.ts:9)' }
```

The snapshot is stored under `riskContext.reachability` on the scan record, keyed
by `file:line:rule`. The rule is part of the question, because the graph ranks the
sinks it looks for by the weakness the finding names. A read of a finished scan
therefore scores the same way on a machine where no graph is open. Two findings
on one line get their own answers in a stable order.

A finding with no file and line is never probed and stays `unknown`. A scan is wired to the graph by the CLI
(`arniko scan`, on unless `--no-graph` or `ARNIKO_GRAPH=0`) and by the MCP server.
An embedded caller gets it by passing `config.graph`.

The graph's index is built by `arniko graph build` and by the first scan that
needs an answer. It lives under the target's `.arniko` directory by default, and
`ARNIKO_GRAPH_INDEX` moves it. The CLI and the MCP server point the scan's own
index somewhere else when the target would otherwise contain it.

## Exploitability comes from the feeds

Exploitability is the one factor whose sources are outside the scan, so it has a
producer of its own. `src/feeds/` fetches CISA KEV, FIRST EPSS and NVD into a local
snapshot. Scoring joins a finding's CVE against it before ranking.

A scan reads the snapshot and never the network. That is not a performance choice. A
risk number that depends on whether the build machine had egress is not a number two
builds can be compared on.

`arniko feeds refresh` fills the snapshot. Every stored
feed records what it read. It carries the `sha256:` of the exact bytes, the row count
the parser accepted, the date the feed states for its contents, and the moment this
install read it.

Four situations produce four different answers, and keeping them apart is the point:

| Situation | Band | Factor | Provenance |
|---|---|---|---|
| CISA KEV lists the CVE | `kev` | 1.0 | measured, source `kev` |
| EPSS ≥ 0.1 and KEV does not list it | `epss` | 0.8 | measured, source `epss` |
| both feeds were read and neither lists it | `none` | 0.3 | measured, source `exploit-feed` |
| no readable snapshot, or the CVE is unknown | `unknown` | 0.5 | **assumed**, source `unknown` |

`none` needs **both** feeds. A readable KEV that does not name the CVE rules out KEV.
It says nothing about a 0.9 EPSS score in a file that failed to parse. So an EPSS
outage degrades the band to `unknown` with the reason, rather than to a measured
`none`.

The asymmetry between the two feeds is deliberate. EPSS can raise the band on its
own, because a score above the threshold is a measurement whoever else is missing.
It can never lower it.

A low EPSS score says nothing about whether CISA has added
the CVE to KEV, so without a readable KEV snapshot the answer is `unknown`, not
`none`. Only a readable KEV catalogue can establish that nothing exploited is known.

The evidence on every measured factor names the feed, its snapshot date and the
CVE:

```
exploitability: { value: 1, provenance: 'measured', source: 'kev',
  evidence: 'CISA KEV 2026-11-23: added 2021-12-10, known ransomware use (CVE-2021-44228)' }
```

And when nothing was read, the assumed factor carries the reason instead of
leaving a reader to guess:

```
exploitability: { value: 0.5, provenance: 'assumed', source: 'unknown',
  evidence: 'CISA KEV unreadable (no kev snapshot in .arniko/feeds; run `arniko feeds refresh`); EPSS 0.000 does not establish that no exploit is known (CVE-2020-0601)' }
```

That sentence is the difference between "not known to be exploited" and "we could
not check". They are not the same claim and they must not be the same number.

**What is not produced by these feeds.** The `public` band is read from a finding
whose adapter asserted `exploitPublic: true`, and no feed wired here writes it. KEV
establishes confirmed exploitation, not that an exploit is published. Inferring one
from the other is the invented measurement this producer exists to remove.

The band stays because a field that is present must not be ignored. The evidence says
plainly that an adapter asserted it rather than naming a snapshot.

**No path into the factor is silent.** Each case names its own origin in the
evidence: a feed snapshot with its date, or an adapter's metadata key that decided the
band. When nothing answered, the evidence reads "no exploit feed answered for this
finding: the factor is the assumed default, which is not a finding that exploitation
is unlikely".

An empty evidence field on an assumed factor would read as "nothing to report". That
is the one thing this factor must never look like.

**Licence.** KEV is CC0. EPSS is free to read and names no licence that permits
redistribution. Its snapshot lives in `.arniko/feeds` (gitignored), is never
committed, and is never served to another party.

A tenant who wants EPSS resolves it under their own key; that is the tenant tier of
`plans/THREAT-POOL.md`.

## Exposure comes from deployment descriptors

Exposure is read from what the repository says about deployment, and only that:

| Descriptor | What it implies |
|---|---|
| compose `ports: "8080:8080"` | internet-facing |
| compose `ports: "127.0.0.1:9000:9000"` | internal |
| compose `expose: "9100"` | internal: a listening port that is not published |
| Kubernetes Service `type: LoadBalancer` or `NodePort` | internet-facing |
| Kubernetes Service `type: ClusterIP` | internal, upgraded to internet if an Ingress routes to it |
| Kubernetes Ingress backend | internet-facing for the service it names |
| Dockerfile `EXPOSE` | internal, with the port as evidence |
| nothing | unknown |

A finding reaches the inventory through its service name, under `metadata.service`
or `metadata.risk.service`. A finding that names no service, or names one the
repository does not deploy, is unknown — never "internal" by default. A compose
service with no port information is unknown too: the file does not say where it
listens.

Exposure is read once per scan, when the scan starts, and the resolved context is
stored with the scan record under `riskContext`. That context holds the services the
descriptors named and the configured asset value. Reading a completed scan therefore
scores it with what that scan saw. Editing a manifest, or changing the configured
asset value, changes the next scan rather than rewriting the last one.

## Declaring context

Adapters and operators supply context under `metadata.risk` on a finding:

```ts
{
  severity: 'high',
  metadata: {
    service: 'api',
    risk: {
      state: 'reachable',        // exploitable | reachable | present | unreachable | not_applicable | unknown
      exposure: 'internet',      // internet | authenticated | internal | unexposed | unknown
      exploitability: 'epss',    // kev | epss | public | none | unknown
      assetValue: 'production',  // production | staging | scratch | unknown
      evidence: { exposure: 'docker-compose.yml publishes 3000' },
    },
  },
}
```

A band name carries the provenance of the band. A bare number is a configured
value: `metadata: { risk: { reachability: 0.65 } }`. Values are clamped into
0.1..1 (base 0.1..10).

A band name the model does not recognise becomes the assumed
default rather than a guess. A scan can declare one asset value for everything with
`new ScanOrchestrator({ scanners, risk: { assetValue: 'production' } })`.

Two measurements are read from adapter metadata directly when present. `cvssScore`
(or a finding's `cvss.v3Score`) supplies the base, and `kev: true` or an `epss`
probability supplies exploitability.

## SLA classes

The output is a class, not a priority word. Triage is a commitment Arniko can
keep. The remediation window is advisory, because the fix happens in the customer's
code. Severity and class are both reported because they answer different questions.

| Class | Condition | Triage | Remediation (advisory) |
|---|---|---|---|
| **P0** | exploitable, internet-facing, production | 4 h | 7 days |
| **P1** | reachable and internet-facing | 1 day | 30 days |
| **P2** | reachable, or present with a high base score | 5 days | 90 days |
| **P3** | present with an unknown path, or a medium base score | 30 days | 180 days |
| **P4** | unreachable, no deployment found, or informational | none | tracked, no deadline |
| **excluded** | not applicable to the stack; the excluding rule is cited | none | none |

Class assignment checks the most dangerous condition first, except for two
measurements of absence. Unreachable, and no deployment found, are
P4 whatever the base score says. Informational findings (base below the low band) are
P4 too, because there is no exploit path to schedule.

`SLA_POLICY` holds the windows in hours. `slaDeadline(class, from, 'triage' |
'fix')` turns one into a date, or `null` where no deadline is owed.

### A worked example

The same finding, acquiring one measurement at a time, in a repository whose
compose file publishes the `api` service on a host port. Generated from
`findingRisk()`:

| Finding | base | reachability | exposure | exploitability | asset | risk | class | triage |
|---|---|---|---|---|---|---|---|---|
| `python.command-injection` from opengrep, no context | 9.5 measured | 0.5 assumed | 0.5 assumed | 0.5 assumed | 0.5 assumed | 0.59/10 | P2 | 120 h |
| plus a graph path from an HTTP handler | 9.5 measured | 0.8 graph | 0.5 assumed | 0.5 assumed | 0.5 assumed | 0.95/10 | P2 | 120 h |
| plus an internet-facing `api` service | 9.5 measured | 0.8 graph | 1.0 deployment | 0.5 assumed | 0.5 assumed | 1.9/10 | P1 | 24 h |
| plus a production asset declared | 9.5 measured | 0.8 graph | 1.0 deployment | 0.5 assumed | 1.0 configured | 3.8/10 | P1 | 24 h |
| a different finding: Trivy CVE, KEV, internet, production | 9.8 cvss | 1.0 proof | 1.0 deployment | 1.0 kev | 1.0 configured | 9.8/10 | P0 | 4 h |
| a secret in a batch `worker` nothing publishes | 7.5 measured | 0.8 graph | 0.5 assumed | 0.5 assumed | 1.0 configured | 1.5/10 | P2 | 120 h |
| the same secret where no path exists | 7.5 measured | 0.1 graph | 0.5 assumed | 0.5 assumed | 0.5 assumed | 0.09/10 | P4 | none |

The class does not move on reachability alone. It moves to P1 when the deployment
is known, and reaches P0 only with a proof of exploitation and a declared
production asset. That is the difference a reader can check by looking at the
factors, rather than having to trust the number.

## The scan score

Findings are ordered by decomposed risk, and the scan's score is the union of the
finding risks:

```
score = 100 × (1 − Π(1 − rᵢ / 10))
```

It rises with severity and with count, never exceeds 100, and leaves an excluded
finding out of the score while still counting it. `risk.sla` is the worst class any
finding falls into. `risk.bySla` counts findings per class, beside the severity
counts. The score orders scans against each other; it is not a CVSS equivalence.

## The cost preview

`arniko cost` predicts a scan's CPU seconds, wall clock and model tokens before
anything runs:

```bash
arniko cost --target .                             # the default scanner set
arniko cost --target . --tools opengrep,betterleaks  # what you plan to run
arniko cost --target . --diff                      # only the working tree's changes
arniko cost --target . --diff origin/main          # what a pull-request scan costs
arniko cost --target . --all --token-price 3       # every scanner it can run, priced
arniko cost --target . --format json               # for CI
```

The estimate is `process start-up + per-1,000-line rate` for each scanner, plus the
tokens a model-backed scanner sends. In diff mode only the files changed against
the revision are measured, at their current length, because a scanner reads whole
files. Untracked files are not part of a diff.

Per-scanner rates are planning constants calibrated by timing real runs. The
measurements are recorded in the comment on `TOOL_RATES` in
`src/cost/estimate.ts`. Every CPU figure is a range (the rate ×0.6 to ×2.5), and
every token figure is a low-to-high range for the probes that scanner sends. The
text output states the assumptions behind both, and the JSON output carries them
in `assumptions`.

Model tokens are counted only for adapters that call a model endpoint (`garak`,
`promptfoo`, `deepteam`, `purpleLlama`, `agentic-security`, `indirect-injection`,
`owasp-llm-top10`). A local classifier, a regex rule engine and a secret scanner
cost zero tokens, and the preview says zero. Money appears only when a token price
is supplied with `--token-price <USD per million>`. Without one the preview reports
tokens and leaves the price with your provider.
