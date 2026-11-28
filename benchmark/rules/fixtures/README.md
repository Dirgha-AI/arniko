# Secret-Scanner Synthetic Fixtures

The synthetic test fixtures for `arniko-secrets` are stored in `arniko-secrets.tar.gz` so GitHub Push Protection does not flag synthetic provider-shaped test tokens on public pushes.

To run the secret-pack fixture coverage tests locally:

```bash
tar -xzf benchmark/rules/fixtures/arniko-secrets.tar.gz -C benchmark/rules/fixtures/
```
