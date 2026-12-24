# Real-repository precision study — codebook addendum (v1.0)

This addendum extends `CODEBOOK.md` v1.1 (the SAST alert codebook) to the two
non-SAST alert families the default install produced on the real-repository
corpus. The unit of analysis, the label vocabulary (`true_positive`,
`false_positive`, `abstain`), the evidence rules, and the threat model are
unchanged.

## A. Secrets alerts (`arniko-secrets`)

The alert claims a credential is committed at the cited line. Label:

- `true_positive` when the cited line contains a real, live credential or real
  private key material in code that ships or is deployed (not a test fixture,
  example, placeholder, documentation sample, or a key generated for tests).
  Cite the credential line and the context that shows it is real or shipping.
- `false_positive` when the value is a test fixture, example, placeholder,
  redacted value, public test key or certificate, documentation sample, or a URL
  whose password is a placeholder or test value. Cite the line and the context
  that shows it (test path, placeholder, example, generated-for-test).
- `abstain` when the snapshot cannot tell whether the credential is live (for
  example, a real-looking token in a fixture whose provenance is unknown). Cite
  the missing evidence.

The dossier redacts credential values (`<REDACTED_...>`); judge from the path,
the surrounding code, and the context, not from the value itself.

## B. IaC alerts (`arniko-iac`)

The alert claims an infrastructure file (Dockerfile, Kubernetes manifest,
Terraform) has the misconfiguration the check names. Label:

- `true_positive` when the cited file really has the misconfiguration the check
  names and the file is a shipping or deployment manifest (for example, a
  Dockerfile that declares no `USER`, no `HEALTHCHECK`, uses `apt`, or pins no
  base image tag).
- `false_positive` when the check misfires (the condition it names is actually
  satisfied) or the file is a test fixture or example that does not ship. Cite
  the line and the context.
- `abstain` when the snapshot cannot tell whether the file ships or the check's
  condition is ambiguous.

## C. Not in scope

`agentic-security` findings ("Insufficient Agent Telemetry Data") are
informational notices with no code location. They are excluded from the
labelled sample and reported separately.
