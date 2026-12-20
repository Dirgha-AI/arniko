# IaC parity fixtures

Three small trees, one per IaC surface, each with a planted misconfiguration:

- `Dockerfile` — a floating base tag (`ubuntu:latest`) and `USER root`.
- `k8s/privileged-deployment.yaml` — a container with `privileged: true`.
- `terraform/main.tf` — an S3 bucket with a `public-read` ACL.

`native/` holds one hand-written JSON document per external scanner, in that
scanner's own schema: `trivy.json` (a `trivy config` report), `checkov.json` (a
`checkov --output json` report) and `kics.json` (a KICS `results.json`).

They are **not captures**. No scanner binary is installed on the build host, and
`tests/fixtures/output/` is reserved for real captures. They exist so
`tests/scanners/iac-parity.test.ts` can prove, without any tool installed, that
each adapter's unified finding count equals the number of failing results its
native document holds, and that the severities and dedup keys map as documented.
Regenerate a native document only by re-deriving it from the tool's published
schema, and update the expected counts in the test in the same change.
