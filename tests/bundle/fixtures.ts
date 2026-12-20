/** Shared scratch directories, file trees and keys for the bundle tests. */

import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { publicKeyHex } from '../../src/bundle/keys.js';

const dirs: string[] = [];

export function scratch(prefix = 'arniko-bundle-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}

export function cleanupScratch(): void {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
}

export function writeFiles(root: string, files: Record<string, string | Buffer>): void {
  for (const [path, content] of Object.entries(files)) {
    const target = join(root, path);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, content);
  }
}

export interface TestKeys {
  privateKey: KeyObject;
  publicHex: string;
}

export function makeKeys(): TestKeys {
  const { privateKey } = generateKeyPairSync('ed25519');
  return { privateKey, publicHex: publicKeyHex(privateKey) };
}
