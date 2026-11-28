# Scanner fixture target

Deliberately vulnerable input used to capture real scanner output (see
`../output/`) and to exercise the adapters' parsers in tests.

- `app/config.ts`, `app/billing.env` — hardcoded AWS key pair and a Stripe key
- `app/vulnerable.py` — pickle, eval, `os.system`, `shell=True`, string-built SQL
- `Dockerfile` — `:latest` base image, runs as root
- `deploy/main.tf` — public-read S3 bucket, SSH open to 0.0.0.0/0
- `deploy/example_key.pem` — placeholder private-key block

Every credential here is fake and format-valid; nothing is a live secret.
