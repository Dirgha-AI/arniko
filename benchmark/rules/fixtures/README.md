# Secret-Scanner Synthetic Fixtures

The synthetic test fixtures for `arniko-secrets` are stored in `arniko-secrets.tar.gz` so GitHub Push Protection does not flag synthetic provider-shaped test tokens on public pushes.

Extraction is automatic: `scripts/ensure-captured-fixtures.mjs` unpacks the archive as vitest's `globalSetup`, so `pnpm test`, `pnpm test:coverage` and a bare `pnpm exec vitest run <file>` all have the tree they need. The unpacked `arniko-secrets/` directory is git-ignored, because the tarball is the committed form.

To extract it by hand instead:

```bash
node scripts/ensure-captured-fixtures.mjs
# or, equivalently:
tar -xzf benchmark/rules/fixtures/arniko-secrets.tar.gz -C benchmark/rules/fixtures/
```
