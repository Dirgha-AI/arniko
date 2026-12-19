/**
 * The licence gate.
 *
 * A hosted Arniko — one running scanners on its own infrastructure for
 * customers — may not run a scanner whose licence forbids providing it as a
 * hosted or managed service. The licence is a field on the registry entry, so
 * these tests assert the gate reads that field rather than a list of names: a
 * tool invented here, with a made-up service-restricted licence, is blocked the
 * same way Bearer is.
 */

import { describe, it, expect } from 'vitest';
import {
  blockedReason,
  deploymentFrom,
  needsHostedPosition,
  type ScannerLicence,
} from '../../src/scanners/licensing.js';
import { scanners } from '../../src/scanners/index.js';

describe('deploymentFrom', () => {
  it('defaults to self-hosted, which is how Arniko is sold today', () => {
    expect(deploymentFrom({})).toBe('self-hosted');
    expect(deploymentFrom({ ARNIKO_DEPLOYMENT: '' })).toBe('self-hosted');
  });

  it('accepts both deployments, whatever case or padding they arrive in', () => {
    expect(deploymentFrom({ ARNIKO_DEPLOYMENT: 'hosted' })).toBe('hosted');
    expect(deploymentFrom({ ARNIKO_DEPLOYMENT: ' Hosted ' })).toBe('hosted');
    expect(deploymentFrom({ ARNIKO_DEPLOYMENT: 'self-hosted' })).toBe('self-hosted');
    expect(deploymentFrom({ ARNIKO_DEPLOYMENT: 'SELF-HOSTED' })).toBe('self-hosted');
  });

  it('refuses an unrecognised value instead of falling back to the permissive branch', () => {
    // A typo that silently selected self-hosted would run a scanner the licence
    // does not permit, so the value is not guessed.
    expect(() => deploymentFrom({ ARNIKO_DEPLOYMENT: 'selfhostd' })).toThrow(/ARNIKO_DEPLOYMENT/);
    expect(() => deploymentFrom({ ARNIKO_DEPLOYMENT: 'production' })).toThrow(/'hosted' or 'self-hosted'/);
  });
});

describe('blockedReason', () => {
  const elastic: ScannerLicence = { spdx: 'Elastic-2.0', hostable: false };
  const mit: ScannerLicence = { spdx: 'MIT', hostable: true };

  it('lets a self-hosted deployment run everything, restricted licences included', () => {
    expect(blockedReason('bearer', elastic, 'self-hosted')).toBeUndefined();
    expect(blockedReason('betterleaks', mit, 'self-hosted')).toBeUndefined();
  });

  it('blocks a service-restricted scanner in a hosted deployment, naming the licence', () => {
    const reason = blockedReason('bearer', elastic, 'hosted');

    expect(reason).toContain('Elastic-2.0');
    expect(reason).toContain('ARNIKO_DEPLOYMENT=hosted');
    expect(reason).toContain('hosted or managed service');
  });

  it('leaves a permissive scanner alone in a hosted deployment', () => {
    expect(blockedReason('betterleaks', mit, 'hosted')).toBeUndefined();
    expect(blockedReason('opengrep', { spdx: 'LGPL-2.1-only', hostable: true }, 'hosted')).toBeUndefined();
  });

  it('reads the licence, not the tool name', () => {
    // A tool that does not exist, and is not named anywhere in the product,
    // is blocked purely because its registration says its licence forbids it.
    // That is what makes the next BUSL or ELv2 scanner a field and not a change
    // to this gate.
    const busl: ScannerLicence = { spdx: 'BUSL-1.1', hostable: false };

    expect(blockedReason('some-future-sast', busl, 'hosted')).toContain('BUSL-1.1');
    expect(blockedReason('some-future-sast', busl, 'self-hosted')).toBeUndefined();
  });

  it('fails closed on a scanner whose licence nobody recorded', () => {
    // Absence of a licence record is not evidence that hosting is allowed.
    expect(blockedReason('unknown-adapter', undefined, 'hosted')).toContain('no licence recorded');
    expect(blockedReason('unknown-adapter', undefined, 'self-hosted')).toBeUndefined();
  });
});

describe('the registry carries the licence for every adapter', () => {
  it('declares an SPDX id for every entry', () => {
    for (const [name, registration] of Object.entries(scanners)) {
      expect(registration.licence.spdx, `${name} has no licence`).toBeTruthy();
      expect(registration.adapter, `${name} names no adapter`).toBeTruthy();
    }
  });

  it('marks the scanners a hosted deployment may not run, and names each licence', () => {
    // Bearer's Elastic License 2.0 and CodeQL's terms both forbid serving the
    // software to third parties; nothing else in the registry does.
    expect(scanners['bearer']?.licence).toMatchObject({ spdx: 'Elastic-2.0', hostable: false });
    expect(scanners['codeql']?.licence).toMatchObject({ spdx: 'LicenseRef-GitHub-CodeQL-Terms', hostable: false });
    expect(blockedReason('bearer', scanners['bearer']?.licence, 'hosted')).toContain('Elastic-2.0');
    expect(blockedReason('codeql', scanners['codeql']?.licence, 'hosted')).toContain('GitHub-CodeQL-Terms');
  });

  it('leaves CodeQL out of --all and names it opt-in', () => {
    // Its terms depend on the codebase's licence and on a GHAS plan Arniko
    // cannot see, so `--all` must not run it on a flag that means "everything".
    expect(scanners['codeql']?.licence.optIn).toBe(true);
    const optIn = Object.entries(scanners)
      .filter(([, registration]) => registration.licence.optIn)
      .map(([name]) => name);
    expect(optIn).toEqual(['codeql']);
  });

  it('labels every tool with an identifier, not a guess', () => {
    // `proprietary` is not an SPDX id: a licence that is not on the list is a
    // LicenseRef, so a reader can tell a checked label from a placeholder.
    for (const [name, registration] of Object.entries(scanners)) {
      expect(registration.licence.spdx, name).not.toBe('proprietary');
      expect(registration.licence.spdx, name).not.toBe('unknown');
    }
  });

  it('states a position on hosted use for every licence that is not permissive', () => {
    // AGPL, LGPL, proprietary and ELv2 alike. The answer may be "yes, and here is
    // why", but it has to be written down: a customer's legal review asks this
    // question about every tool in the list, not only the two that are awkward.
    const silent = Object.entries(scanners)
      .filter(([, registration]) => needsHostedPosition(registration.licence))
      .filter(([, registration]) => !registration.licence.hostedNote?.trim())
      .map(([name]) => name);

    expect(silent).toEqual([]);
  });

  it('leaves the permissive licences out of that requirement', () => {
    expect(needsHostedPosition({ spdx: 'MIT', hostable: true })).toBe(false);
    expect(needsHostedPosition({ spdx: 'Apache-2.0', hostable: true })).toBe(false);
    expect(needsHostedPosition({ spdx: 'AGPL-3.0', hostable: true })).toBe(true);
    expect(needsHostedPosition({ spdx: 'Elastic-2.0', hostable: false })).toBe(true);
    expect(needsHostedPosition({ spdx: 'proprietary', hostable: true })).toBe(true);
    // An SPDX expression is read term by term: this product's own dual licence
    // needs no note, and one restrictive term anywhere is enough to owe one.
    // MPL-2.0 is weak copyleft, so the dual licence does owe a position even
    // though one half of it is permissive.
    expect(needsHostedPosition({ spdx: 'Apache-2.0 OR MPL-2.0', hostable: true })).toBe(true);
    expect(needsHostedPosition({ spdx: 'MIT OR Elastic-2.0', hostable: true })).toBe(true);
  });

  it('names the copyleft tools, so a legal review can find them', () => {
    const copyleft = Object.entries(scanners)
      .filter(([, registration]) => /AGPL|LGPL/.test(registration.licence.spdx))
      .map(([name]) => name)
      .sort();

    expect(copyleft).toEqual(['opengrep', 'spotbugs', 'trufflehog']);
  });

  it('does not mark any other scanner as un-hostable without a reason recorded in NOTICE', () => {
    const restricted = Object.entries(scanners)
      .filter(([, registration]) => !registration.licence.hostable)
      .map(([name]) => name);

    // Adding one is deliberate: this assertion is the prompt to put its licence
    // and its consequence in NOTICE and docs/docker.md in the same change.
    expect(restricted).toEqual(['bearer', 'codeql']);
  });
});
