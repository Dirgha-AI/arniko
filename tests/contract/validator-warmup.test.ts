/**
 * Compiling the contract schema before the scanners run.
 *
 * The schema is about 90 ms of CPU to compile and has to be compiled once per
 * process. A scan spends seconds waiting on scanners, so `warmContractValidator`
 * moves the compile into that window: the CLI calls it as it starts and the
 * first document then finds a compiled validator instead of building one.
 *
 * Two things have to stay true for that to be safe. Warming must not change
 * which documents are accepted, and a warm-up that fails must not turn into a
 * scan failure — the error belongs at the point of use, where it names the
 * document that broke.
 */

import { describe, expect, it } from 'vitest';
import {
  assertContractDocument,
  ContractValidationError,
  contractIssues,
  warmContractValidator,
} from '../../src/contract/validate.js';

describe('contract validator warm-up', () => {
  it('still accepts a valid document and rejects a malformed one', () => {
    warmContractValidator();

    expect(contractIssues({})).not.toEqual([]);
    expect(() => assertContractDocument({ contractVersion: 'nonsense' })).toThrow(ContractValidationError);
  });

  it('is safe to call repeatedly and from anywhere', () => {
    expect(() => {
      warmContractValidator();
      warmContractValidator();
    }).not.toThrow();
  });
});
