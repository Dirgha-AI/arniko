/**
 * The Rust CSAF 2.0 VEX engine through the napi addon: findings in, signed document out,
 * signature verified, tampered document rejected.
 *
 * The engine is optional at runtime, so this file skips when the addon was not built. CI sets
 * ARNIKO_REQUIRE_VEX_NATIVE=1 in the job that builds it, which turns a skip into a failure:
 * a build that never exercises the binding must not pass as green.
 */

import { describe, expect, it } from 'vitest';
import {
  generateVexAttestation,
  probeVexEngine,
  serializeVexAttestation,
  verifyVexAttestation,
} from '../src/vex/index.js';
import type { CsafVexAttestation, VexAttestationInput } from '../src/vex/index.js';

const status = probeVexEngine();
const required = process.env.ARNIKO_REQUIRE_VEX_NATIVE === '1';

const INPUT: VexAttestationInput = {
  projectName: 'dirgha-kernel',
  projectVersion: '0.2.0',
  signingSeed: 'test-seed-not-a-production-key',
  projectPurl: 'pkg:generic/dirgha-kernel@0.2.0',
  sbomFormat: 'CycloneDx1_6',
  components: [
    { name: 'lokahi-gate', version: '0.2.0', purl: 'pkg:cargo/lokahi-gate@0.2.0' },
    { name: 'dtrack-rs', version: '0.2.0', purl: 'pkg:cargo/dtrack-rs@0.2.0' },
  ],
  findings: [
    {
      vulnerabilityId: 'CVE-2026-4091',
      cweId: 'CWE-295',
      productPurl: 'pkg:cargo/lokahi-gate@0.2.0',
      status: 'fixed',
      justification: 'symbolic_ast_patch_applied',
      remediationDetail: 'Strict certificate verification restored in the TLS client',
    },
    {
      vulnerabilityId: 'CWE-798',
      cweId: 'CWE-798',
      status: 'not_affected',
      justification: 'code_not_reachable',
      remediationDetail: 'The hardcoded key is in a test fixture, unreachable from the server binary',
    },
  ],
};

it.runIf(required)('loads the native addon when ARNIKO_REQUIRE_VEX_NATIVE=1', () => {
  expect(status.available, `engine unavailable: ${JSON.stringify(status)}`).toBe(true);
});

describe.skipIf(!status.available)('native CSAF 2.0 VEX engine', () => {
  it('reports which engine build answered', () => {
    if (!status.available) throw new Error('unreachable');
    expect(status.engine.engine).toBe('dtrack-rs');
    expect(status.engine.csaf_version).toBe('2.0');
    expect(status.engine.signature).toBe('ed25519');
    expect(status.engine.digest).toBe('blake3');
  });

  it('turns findings into a signed document that verifies', () => {
    const document = generateVexAttestation(INPUT);

    expect(document.csaf_version).toBe('2.0');
    expect(document.project_name).toBe('dirgha-kernel');
    expect(document.sbom_format).toBe('CycloneDx1_6');
    expect(document.components.map((c) => c.purl)).toEqual([
      'pkg:cargo/lokahi-gate@0.2.0',
      'pkg:cargo/dtrack-rs@0.2.0',
    ]);
    expect(document.vex_statements).toEqual([
      {
        vulnerability_id: 'CVE-2026-4091',
        cwe_id: 'CWE-295',
        product_purl: 'pkg:cargo/lokahi-gate@0.2.0',
        status: 'fixed',
        justification: 'symbolic_ast_patch_applied',
        remediation_detail: 'Strict certificate verification restored in the TLS client',
      },
      {
        // No productPurl of its own: the statement names the project.
        vulnerability_id: 'CWE-798',
        cwe_id: 'CWE-798',
        product_purl: 'pkg:generic/dirgha-kernel@0.2.0',
        status: 'not_affected',
        justification: 'code_not_reachable',
        remediation_detail:
          'The hardcoded key is in a test fixture, unreachable from the server binary',
      },
    ]);

    expect(document.attestation_blake3).toMatch(/^[0-9a-f]{64}$/);
    expect(document.ed25519_pubkey_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(document.ed25519_sig_hex).toMatch(/^[0-9a-f]{128}$/);

    const verdict = verifyVexAttestation(document);
    expect(verdict.valid).toBe(true);
    if (verdict.valid) {
      expect(verdict.statement_count).toBe(2);
      expect(verdict.ed25519_pubkey_hex).toBe(document.ed25519_pubkey_hex);
    }
  });

  it('verifies the stored text form, not just the object', () => {
    const text = serializeVexAttestation(generateVexAttestation(INPUT));
    expect(verifyVexAttestation(text).valid).toBe(true);
  });

  it('rejects a document whose statement was edited', () => {
    const document = generateVexAttestation(INPUT);
    const tampered: CsafVexAttestation = {
      ...document,
      vex_statements: document.vex_statements.map((statement, index) =>
        index === 0 ? { ...statement, status: 'not_affected' as const } : statement
      ),
    };

    const verdict = verifyVexAttestation(tampered);
    expect(verdict.valid).toBe(false);
    if (!verdict.valid) expect(verdict.reason).toContain('does not match the document contents');
  });

  it('rejects a tampered signature and a tampered public key', () => {
    const document = generateVexAttestation(INPUT);
    const flippedSignature = { ...document, ed25519_sig_hex: `00${document.ed25519_sig_hex.slice(2)}` };
    expect(verifyVexAttestation(flippedSignature).valid).toBe(false);

    const otherSeed = generateVexAttestation({ ...INPUT, signingSeed: 'a-different-seed' });
    expect(otherSeed.ed25519_pubkey_hex).not.toBe(document.ed25519_pubkey_hex);
    const swappedKey = { ...document, ed25519_pubkey_hex: otherSeed.ed25519_pubkey_hex };
    expect(verifyVexAttestation(swappedKey).valid).toBe(false);
  });

  it('is deterministic for the same seed and input', () => {
    const first = generateVexAttestation(INPUT);
    const second = generateVexAttestation(INPUT);
    expect(second.attestation_blake3).toBe(first.attestation_blake3);
    expect(second.ed25519_sig_hex).toBe(first.ed25519_sig_hex);
  });

  it('refuses to sign a document that asserts nothing', () => {
    expect(() => generateVexAttestation({ ...INPUT, findings: [] })).toThrow(
      /findings must contain at least one finding/
    );
  });

  it('refuses a blank product identifier, project PURL included', () => {
    expect(() =>
      generateVexAttestation({ ...INPUT, projectPurl: '   ', findings: [{ vulnerabilityId: 'CVE-2026-2', cweId: 'CWE-1' }] })
    ).toThrow(/has no productPurl and the input has no projectPurl/);
  });

  it('refuses an unknown status instead of guessing one', () => {
    expect(() =>
      generateVexAttestation({
        ...INPUT,
        findings: [
          { vulnerabilityId: 'CVE-2026-1', cweId: 'CWE-1', status: 'probably-fine' as never },
        ],
      })
    ).toThrow(/is not one of not_affected, affected, fixed, under_investigation/);
  });
});
