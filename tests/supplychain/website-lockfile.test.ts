/**
 * Website lockfile: the transitive packages patched through
 * website/pnpm-workspace.yaml overrides stay at or above their first fixed
 * version, so a lockfile refresh cannot silently reintroduce a vulnerable
 * Docusaurus dependency.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const lockfile = readFileSync(fileURLToPath(new URL('../../website/pnpm-lock.yaml', import.meta.url)), 'utf8');

/** First fixed version for each advisory in the 27 Dec 2026 audit. */
const FLOORS: Record<string, [number, number, number]> = {
  'cross-spawn': [7, 1, 1],
  'websocket-driver': [0, 8, 3],
  uuid: [11, 1, 1],
  'serialize-javascript': [7, 1, 3],
  tinypool: [2, 1, 2],
  parse5: [8, 1, 1],
  domutils: [4, 1, 0],
  'css-what': [8, 1, 0],
};

function resolvedVersions(name: string): string[] {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`^  ${escaped}@([0-9]+\\.[0-9]+\\.[0-9]+):$`, 'gm');
  return [...lockfile.matchAll(pattern)].map((match) => match[1] ?? '');
}

function atLeast(version: string, floor: [number, number, number]): boolean {
  const parts = version.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) {
    const part = parts[i] ?? 0;
    const bound = floor[i] ?? 0;
    if (part !== bound) return part > bound;
  }
  return true;
}

describe('website lockfile security floors', () => {
  for (const [name, floor] of Object.entries(FLOORS)) {
    it(`${name} resolves at or above ${floor.join('.')}`, () => {
      const versions = resolvedVersions(name);
      expect(versions.length, `${name} is missing from website/pnpm-lock.yaml`).toBeGreaterThan(0);
      for (const version of versions) {
        expect(atLeast(version, floor), `${name}@${version} is below ${floor.join('.')}`).toBe(true);
      }
    });
  }
});
