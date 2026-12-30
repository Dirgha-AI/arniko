/**
 * The scanner registry contract (B3).
 *
 * Every registered adapter is a claim that Arniko can run it and report what
 * happened. Three facts have to exist for every entry before that claim is
 * checkable: a licence record the hosted gate reads, a transport declaration
 * (with a signals key for every CLI adapter), a supported version range for
 * every CLI binary, and at least one capability mapping so a requested scanner
 * is never reported as `unsupported` by accident.
 *
 */

import { describe, expect, it } from 'vitest';
import { scanners } from '../../src/scanners/index.js';
import { SIGNALS } from '../../src/scanners/signals.js';
import { TOOL_VERSIONS } from '../../src/scanners/versions.js';
import { CAPABILITY_DEFINITIONS, capabilitiesForScanner } from '../../src/capabilities/registry.js';
const entries = Object.entries(scanners);
const cli = entries.filter(([, registration]) => registration.transport === 'cli');
const http = entries.filter(([, registration]) => registration.transport === 'http');
const inProcess = entries.filter(([, registration]) => registration.transport === 'in-process');

describe('the scanner registry contract', () => {
  it('registers more than thirty adapters', () => {
    expect(entries.length).toBeGreaterThan(30);
  });

  it('gives every adapter an adapter class, a transport and a licence record', () => {
    for (const [id, registration] of entries) {
      expect(registration.adapter, id).toMatch(/^[A-Z][A-Za-z0-9]*$/);
      expect(['cli', 'http', 'in-process'], id).toContain(registration.transport);
      expect(registration.licence.spdx.trim(), id).not.toBe('');
      expect(typeof registration.licence.hostable, id).toBe('boolean');
    }
  });

  it('declares a signals key for every CLI adapter and none for the others', () => {
    for (const [id, registration] of entries) {
      if (registration.transport === 'cli') {
        expect(Object.hasOwn(SIGNALS, registration.signals), `${id} names an unknown signals key`).toBe(true);
      } else {
        expect(registration.signals, `${id} is ${registration.transport} and must not declare CLI signals`).toBeUndefined();
      }
    }
  });

  it('declares a supported version range for every CLI adapter', () => {
    const missing = cli.filter(([id]) => !TOOL_VERSIONS[id]).map(([id]) => id);
    expect(missing).toEqual([]);
    for (const [id] of cli) {
      const range = TOOL_VERSIONS[id];
      expect(range?.min, id).toMatch(/^\d+\.\d+\.\d+$/);
      expect(Array.isArray(range?.tested), id).toBe(true);
      expect(typeof range?.verified, id).toBe('boolean');
    }
  });

  it('maps every registered adapter to at least one capability', () => {
    const unmapped = entries.filter(([id]) => capabilitiesForScanner(id).length === 0).map(([id]) => id);
    expect(unmapped).toEqual([]);
  });

  it('names only registered adapters in the capability definitions', () => {
    const unknown = [...new Set(CAPABILITY_DEFINITIONS.flatMap((definition) => definition.scanners))].filter(
      (id) => !Object.hasOwn(scanners, id),
    );
    expect(unknown).toEqual([]);
  });
});
