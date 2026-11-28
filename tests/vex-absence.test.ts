/**
 * Graceful absence. The native engine is optional, and when it is not there the API must say so
 * in a way a caller can act on: a typed error naming the file it looked for and the command that
 * builds it. Never an empty document, never an unsigned one, never a fake signature.
 *
 * This file runs everywhere, with or without the addon: it points the loader at a path that does
 * not exist, which is what a machine without `pnpm build:native` looks like.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import type * as VexModule from '../src/vex/index.js';

// Relative on purpose: a caller may set it that way, and the loader has to resolve it once.
const MISSING = './nonexistent/arniko-vex.native.node';
const MISSING_ABSOLUTE = `${process.cwd()}/nonexistent/arniko-vex.native.node`;
process.env.ARNIKO_VEX_NATIVE_PATH = MISSING;

let vex: typeof VexModule;

beforeAll(async () => {
  vex = await import('../src/vex/index.js');
});

describe('the VEX engine when the native addon is not built', () => {
  it('reports the engine as unavailable and names what is missing', () => {
    const status = vex.probeVexEngine();
    expect(status.available).toBe(false);
    if (status.available) return;
    expect(status.code).toBe('ARNIKO_VEX_ENGINE_UNAVAILABLE');
    expect(status.missing).toBe(MISSING_ABSOLUTE);
    expect(status.reason).toContain('does not exist');
    expect(status.hint).toContain('pnpm build:native');
  });

  it('throws a typed error from generate instead of returning a document', () => {
    let thrown: unknown;
    try {
      vex.generateVexAttestation({
        projectName: 'dirgha-kernel',
        projectVersion: '0.2.0',
        signingSeed: 'seed',
        findings: [{ vulnerabilityId: 'CVE-2026-4091', cweId: 'CWE-295' }],
      });
    } catch (error) {
      thrown = error;
    }

    expect(thrown).toBeInstanceOf(vex.VexEngineUnavailableError);
    const error = thrown as InstanceType<typeof vex.VexEngineUnavailableError>;
    expect(error.code).toBe(vex.VEX_ENGINE_UNAVAILABLE);
    expect(error.missing).toBe(MISSING_ABSOLUTE);
    expect(error.hint).toContain('pnpm build:native');
    expect(error.message).toContain('ARNIKO_VEX_NATIVE_PATH');
    expect(error.message).toContain(MISSING_ABSOLUTE);
  });

  it('throws the same typed error from verify', () => {
    expect(() => vex.verifyVexAttestation('{}')).toThrow(vex.VexEngineUnavailableError);
  });

  it('resolves a relative override once, against the working directory', () => {
    const status = vex.probeVexEngine();
    if (status.available) return;
    // The file is missing either way; what matters is that the path reported back is absolute,
    // so the loader never checks one directory and requires another.
    expect(status.missing.startsWith('/')).toBe(true);
    expect(status.missing.endsWith('arniko-vex.native.node')).toBe(true);
  });

  it('answers the availability probe without throwing', () => {
    expect(vex.isVexEngineAvailable()).toBe(false);
  });
});
