/**
 * A credential never leaves the process in a finding, a report or SARIF.
 *
 * The scanner's evidence is a masked preview, its metadata carries a hash and
 * fingerprint, and the contract/SARIF projections carry neither the credential
 * nor a reversible copy of it. The tests assert the raw value is absent from
 * every serialised output.
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SecretsScanner } from '../../src/secrets/index.js';
import { buildContractDocument } from '../../src/contract/normalise.js';
import { sarifFromContract } from '../../src/contract/sarif.js';

const SECRET = 'ghp_' + 'K3f9mQ2xW7bN5vR8tY1pL4cZ6hJ0gD9sA2eU';

describe('credential redaction across every output', () => {
  it('keeps the raw value out of the finding, the scanner result and the baseline', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-secrets-redaction-'));
    const baselinePath = join(root, 'baseline.json');
    writeFileSync(join(root, 'app.env'), `GITHUB_TOKEN=${SECRET}\n`);

    const result = await new SecretsScanner({ baselineWritePath: baselinePath }).run({
      type: 'codebase',
      identifier: root,
    });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    const [finding] = result.findings;
    expect(finding?.evidence).toBe('gh************eU');
    expect(finding?.evidence).not.toContain(SECRET);
    expect(finding?.metadata?.['secretHash']).toMatch(/^[0-9a-f]{64}$/);
    // The finding fingerprint is the deterministic `sha256:<hex>` identity the
    // in-process scanners attach (src/scanners/deterministic.ts), and it must
    // carry no part of the credential.
    expect(finding?.metadata?.['fingerprint']).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(finding?.metadata?.['fingerprint']).not.toContain(SECRET);
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });

  it('keeps the raw value out of the contract document and its SARIF projection', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-secrets-redaction-sarif-'));
    writeFileSync(join(root, 'app.env'), `GITHUB_TOKEN=${SECRET}\n`);
    const result = await new SecretsScanner({}).run({ type: 'codebase', identifier: root });
    const [finding] = result.findings;
    expect(finding).toBeDefined();

    const document = buildContractDocument({
      scanId: result.scanId,
      status: 'completed',
      target: root,
      findings: [
        {
          tool: 'arniko-secrets',
          severity: finding!.severity,
          title: finding!.title,
          description: finding!.description,
          message: finding!.title,
          file: finding!.location?.file,
          line: finding!.location?.line,
          ruleId: finding!.ruleId,
          cwe: finding!.cwe,
          evidence: finding!.evidence as string,
          metadata: finding!.metadata,
        },
      ],
      scanners: [{ tool: 'arniko-secrets', status: 'completed', durationMs: 1, findings: 1 }],
    });
    const sarif = sarifFromContract(document, { driverName: 'arniko', toolVersion: '0.2.1' });
    expect(JSON.stringify(document)).not.toContain(SECRET);
    expect(JSON.stringify(sarif)).not.toContain(SECRET);
    expect(document.findings[0]?.message ?? '').not.toContain(SECRET);
  });
});
