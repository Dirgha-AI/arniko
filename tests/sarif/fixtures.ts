import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { sarifFromContract, type SarifDocument, type SarifProjectionOptions } from '../../src/contract/sarif.js';
import type { ContractDocument } from '../../src/contract/types.js';

export const SARIF_FIXTURES = [
  'empty',
  'all-states',
  'suppressed',
  'missing-scanner',
  'image',
  'paths',
  'mixed-rules',
] as const;

export type SarifFixtureName = (typeof SARIF_FIXTURES)[number];

const FIXTURE_ROOT = fileURLToPath(new URL('../fixtures/sarif/', import.meta.url));

export function contractFixture(name: SarifFixtureName): ContractDocument {
  return JSON.parse(readFileSync(`${FIXTURE_ROOT}${name}.contract.json`, 'utf8')) as ContractDocument;
}

export function sarifFixture(name: SarifFixtureName, options: SarifProjectionOptions = {}): SarifDocument {
  return sarifFromContract(contractFixture(name), { toolVersion: '0.2.1', ...options });
}
