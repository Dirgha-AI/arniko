# IaC check fixtures

One directory per check id under the framework it belongs to. Each holds three
cases, and `tests/iac/fixtures.test.ts` runs the check against each one.

| File | The resource it holds | The result it must get |
|---|---|---|
| `vulnerable.<ext>` | the resource the check was written to catch | `failed` |
| `safe.<ext>` | the compliant twin of that resource | `passed` |
| `absent.<ext>` | the resource with the attribute omitted, where the default is insecure | `failed` |
| `absent-safe.<ext>` | the resource with the attribute omitted, where the default is secure | `passed` |

A check states its absence case with one of the last two names. There is no
third option and no default: the directory names the answer, so a reviewer reads
what the check believes about the provider's default.

## Rules

- One directory per check id, named exactly as the check's `id`.
- One resource per case file, and it is a type the check names. A case that held
  two judged resources would let the check pass on the wrong one.
- The safe twin differs from the vulnerable fixture in the attribute the check
  reads, and in nothing else that another check in the same file reads.
- A file extension the reader knows: `.tf` for Terraform, `.yaml` for Kubernetes
  and CloudFormation, and `Dockerfile` for Dockerfile. The fixture harness fails
  a case whose file does not parse.
- A connection check puts the connected resource in the same case file. The
  connection leaf needs the edge, so the fixture is the pair.

## Why absence is a case of its own

The provider's default is often the vulnerability. AWS leaves a Kinesis stream
unencrypted without `encryption_type`, and a GCP firewall with no `source_ranges`
is open to every address. A check written as a negative operator passes when the
attribute is missing, so it reports the resource it was written to catch as
clean. The `absent` case is that resource, and `when_missing: fail` in the check
is what makes it fail.
