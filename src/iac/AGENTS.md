# `src/iac/` — infrastructure-as-code scanning

Seven readers, one shape, one policy engine and a catalogue of questions that need
a credential. Read this before adding a check.

## Purpose

Parse Terraform and its state, Kubernetes, Dockerfiles, CloudFormation, ARM
templates, exported Azure resources, Cloud Asset Inventory exports and the three
clouds' authorization documents into resources, resolve references into edges, and
judge each against a declarative check. Answer with four outcomes, never two, and
say which questions the scan could not ask.

## Invariants

- **Four check statuses.** `passed`, `failed`, `unknown`, `skipped`. An operand
  this reader does not evaluate returns `unknown` with the expression quoted.
  `unknown` survives `and`/`or`/`not`: `and` fails only on a failed child.
- **A probe is a question, not a verdict.** Whether root has an MFA device or
  GuardDuty runs is in no exported file. Those live in `rules/probes/cloud.yml`,
  are resolved only against a provider and service the tree holds, and answer
  `needs_credentials` with the call that would answer them. Never a pass, never a
  finding. See `probes.ts`.
- **Deployed and declared are different facts.** A resource from
  `terraform.tfstate`, an exported Azure list or an asset export carries
  `origin: 'deployed'`; one from HCL or an ARM template carries `declared`. A
  policy stored as a JSON string is parsed by `tfstate.ts` and `arm.ts`.
- **A resource whose body the export did not carry is `incomplete`, and every
  check over it is `unknown`.** `az resource list` returns names and types with no
  properties, and an asset export without `--content-type=resource` records the
  asset and not its configuration. Names must never read as a clean set.
- **A missing attribute is a fact, not an unknown.** Only an unresolved value is.
- **Say what absence means when the default is the vulnerability.** A negative
  operator passes on a missing attribute: right for an S3 bucket with no `acl`,
  wrong for a Kinesis stream with no `encryption_type`. Read the provider's default
  first, and set `when_missing: fail` when the default is insecure.
- **Absence is judged at the leaf, and a `not` inverts it.** `when_missing` fires
  whenever the path names no value, including `properties: {}`. Do not put it under
  a `not`: `not(is_empty)` already fails on absence, and `when_missing: fail` under
  that `not` turns the failure into a pass.
- **A resource the plan will not build is `skipped`.** Terraform writes it as
  `count = 0`, ARM as `"condition": false`, and a finding about it is about nothing.
- **A file that cannot be read is named.** `graph.unreadable` holds each failed
  candidate with the parser's message, and `arniko iac` exits 2 when nothing could
  be analysed, so an empty result is never a pass.
- **A check is data.** It lives in `rules/iac/<framework>.yml`, validates against
  `checks.ts`, and names in `checkov:` the check it reimplements. No Checkov code
  is vendored here.
- **Derived facts are named `_derived.*`.** Two conditions cannot be correlated
  across a repeated block or a list, so the parser computes them once
  (`deriveFacts`, `deriveDockerFacts`, the firewall derivation in `gcpAsset.ts`).
- **Connections are symmetric.** Terraform writes an association on whichever
  resource the provider puts it, so a `connection` leaf counts an edge either way.
- **A scan builds its graph index once.** `indexGraph` in `policy.ts` holds the
  type at an address and an address's neighbours. `runCheck` takes it; omitting it
  builds one per call, which is right for one check and quadratic in a loop.

## Frameworks and their vocabulary

| Framework | Resource `type` | One resource per |
|---|---|---|
| Terraform | the provider type, `aws_s3_bucket`; data sources are `data.<type>` | `resource` / `data` block, or state instance |
| Kubernetes | the `kind` | YAML document, `List.items` flattened |
| Dockerfile | `Dockerfile` | file, holding its instruction list |
| CloudFormation | the `Type`, `AWS::S3::Bucket` | `Resources` entry |
| IAM | `PolicyStatement` (AWS), `IamBinding` (GCP), `RoleDefinition`, `RoleAssignment` (Azure) | statement, binding, definition or assignment |
| ARM | the type lowercased, `microsoft.storage/storageaccounts` | `resources` entry, nested child, or exported record |
| GCP asset | the asset type lowercased, `storage.googleapis.com/bucket` | asset in a Cloud Asset Inventory export |

The two export frameworks lowercase the type, because Resource Graph reports
`microsoft.storage/storageaccounts` where a template writes
`Microsoft.Storage/storageAccounts`, and both name one type. One check then reads
a template and an export of the same resource.

An IAM document is judged statement by statement. The facts one path cannot state
come from `derivePolicyFacts`, `deriveBindingFacts` and the two Azure derivations.
Those resources carry `provider`, how a probe knows which cloud the tree holds.

## Tests

```bash
pnpm vitest run tests/iac tests/e2e/iac.test.ts
```

`cloud-config.test.ts` covers Terraform state, AWS policy documents and probes,
including the deposed instance that must not be judged. `cloud-config-azure-gcp.test.ts`
covers ARM, Azure and Cloud Asset Inventory exports and the GCP and Azure policy
documents, including the template expression that must answer `unknown` and the
inventory export that must answer `unknown` rather than `passed`. `pack.test.ts`
covers the engine, `scan.test.ts` the readers, the accounting and the cost of a
large tree, and `coverage-doc.test.ts` fails when the document and pack disagree.

`fixtures.test.ts` is the gate every check has to pass: one directory per check
under `tests/fixtures/iac/pack/<framework>/<ID>/` with a violation, a compliant
twin and an absence case. Read `tests/fixtures/iac/pack/README.md` first.

## Pack layout

One file per framework, except Terraform and IAM, which a reviewer needs split by
provider: `terraform-aws-storage.yml`, `terraform-azure.yml`, `iam-policy-gcp.yml`.
`loadChecks` reads every `*.yml` in `rules/iac`, so a new file needs no
registration, and `node scripts/iac-coverage.mjs` regenerates the coverage tables.

## Never

- Never let a check pass because its operand, or the body of its resource, could
  not be read.
- Never report a probe as a pass, and never drop it for want of a credential.
  `probesConsidered` states the denominator.
- Never judge a deposed state instance, which is the object a replace destroyed.
- Never report a resource a `count = 0` block or a false condition does not create.
- Never add a check without its three fixtures, or whose condition would fire on
  the compliant fixture in `tests/fixtures/iac/compliant/`. A check with no
  fixture is a claim that nobody can run.

## Owner

Department 4 — Infrastructure. Failure mode: a policy that reads green because
the parser produced no resources.
