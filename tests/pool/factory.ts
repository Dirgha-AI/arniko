/**
 * One valid item, and the small mutations each test needs.
 *
 * Kept out of the test collection so the fixtures read as a factory rather than as
 * assertions, and so every test starts from something that would publish.
 */

import { buildItem, buildProof, digestOfContent, type ItemInput, type ProofInput } from '../../src/pool/index.js';

export function proofInput(overrides: Partial<ProofInput> = {}): ProofInput {
  return {
    template: 'CWE-89',
    harness: { image: 'node:24-bookworm-slim', digest: null },
    check: {
      language: 'javascript',
      files: [
        {
          path: 'check.mjs',
          content:
            "import assert from 'node:assert';\nconst payload = \"' OR 1=1 --\";\nassert.throws(() => run(payload), /syntax error/);\n",
        },
      ],
    },
    assertion: 'the payload reached the query and changed it',
    lastRun: { at: '2026-11-24T09:00:00.000Z', verdict: 'proven', container: 'node:24-bookworm-slim' },
    ...overrides,
  };
}

export function itemInput(overrides: Partial<ItemInput> = {}): ItemInput {
  return {
    issuer: 'arniko-local',
    vulnerability: 'CVE-2021-44228',
    state: 'present',
    support: { kind: 'scanner_output', ref: 'opengrep:log4j-jndi' },
    scope: {
      kind: 'package',
      purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
      range: '<2.15.0',
      ecosystem: 'Maven',
    },
    evidence: [{ kind: 'scanner_output', ref: 'opengrep:log4j-jndi', digest: digestOfContent('opengrep rule log4j-jndi') }],
    proof: buildProof(proofInput()),
    fetchedAt: '2026-11-24T09:00:00.000Z',
    evidenceGrade: 'registry',
    // The candidate shape: the submitter presents an issuer chain and the publisher
    // seals it. `unattested` is the anonymous path, and the schema confines it to
    // `present` about a repository.
    attestation: 'verified',
    ...overrides,
  };
}

export function validItem(overrides: Partial<ItemInput> = {}) {
  return buildItem(itemInput(overrides));
}

/** A deep copy, so a test can mutate one field without touching another test's item. */
export function copy<T>(value: T): T {
  return structuredClone(value);
}
