/**
 * The warm-rerun budget.
 *
 * A cache is only worth its disk when the second scan of an unchanged tree is
 * much cheaper than the first. This builds a 200-file monorepo-shaped tree,
 * scans it once through the real credential detector to fill the cache, then
 * scans the same tree again from a fresh cache object that has only the file to
 * go on. The assertion is the product requirement - warm is at least 5x faster -
 * and the ratio is printed with both durations so a failure says what it was.
 *
 * Why a ratio and not a millisecond budget: the absolute time depends on the
 * host, and this suite runs on a 2-core box that is often busy. The ratio is
 * what the cache promises, and the margin here is large - cold runs every rule
 * over every file, warm runs a hash - so a 5x floor is a tripwire, not a
 * measurement of the hardware.
 *
 * What is measured is the incremental scan itself, with the file contents
 * already in memory: both runs pay the same hashing, and only the cold one pays
 * detection. The detector is the shipped secret pack, so the work skipped is
 * real work and not a sleep.
 */

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { ContentAddressedCache } from '../../src/performance/cache.js';
import {
  incrementalScan,
  normaliseFindings,
  type IncrementalFile,
  type NormalizedFinding,
} from '../../src/performance/incremental.js';
import { detectFile } from '../../src/secrets/detect.js';
import { loadSecretPack } from '../../src/secrets/pack.js';

/** A tree big enough that detection dominates a hash, small enough for a 2-core box. */
const FILE_COUNT = 200;
/** Lines per file, each naming a provider so many rules try their expression. */
const LINES_PER_FILE = 24;

const PROVIDERS = [
  'aws', 'github', 'gitlab', 'slack', 'stripe', 'twilio', 'sendgrid', 'npm',
  'pypi', 'google', 'azure', 'heroku', 'datadog', 'shopify', 'discord', 'openai',
];

/** Deterministic noise, so the fixture is the same tree on every run. */
function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}

const ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

function token(next: () => number, length: number): string {
  let out = '';
  for (let index = 0; index < length; index++) out += ALPHABET[Math.floor(next() * ALPHABET.length)];
  return out;
}

/** One file of plausible source, with provider names that wake the rule pack. */
function sourceOf(index: number): string {
  const next = random(index + 1);
  const lines: string[] = [`// service ${index}`, `export const service = 'svc-${index}';`];
  for (let line = 0; line < LINES_PER_FILE; line++) {
    const provider = PROVIDERS[(index + line) % PROVIDERS.length];
    lines.push(`const ${provider}_credential_${line} = "${token(next, 32)}";`);
    lines.push(`// ${provider} client for service ${index}, line ${line}`);
  }
  return lines.join('\n');
}

const root = mkdtempSync(join(tmpdir(), 'arniko-a10-budget-'));
const cacheFile = join(root, '.arniko-cache.json');
const files: IncrementalFile[] = [];
for (let index = 0; index < FILE_COUNT; index++) {
  const path = join(root, `service-${String(index).padStart(3, '0')}.ts`);
  const content = sourceOf(index);
  writeFileSync(path, content);
  files.push({ path, content });
}

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

const pack = loadSecretPack();

/** The detector's answer in its reportable form: no credential value survives. */
function scanOne(entry: IncrementalFile): NormalizedFinding[] {
  const detected = detectFile(entry.path, pack, undefined, { decode: true });
  return normaliseFindings(
    detected.matches.map((match) => ({
      tool: 'arniko-secrets',
      ruleId: match.match.rule.id,
      severity: match.match.rule.severity,
      file: match.match.file,
      line: match.match.line,
      message: match.match.rule.description,
    }))
  );
}

function validFindings(value: unknown): NormalizedFinding[] | null {
  return Array.isArray(value) ? (value as NormalizedFinding[]) : null;
}

describe('warm-rerun budget', () => {
  it('is at least 5x faster on a 200-file tree that did not change', async () => {
    const coldCache = new ContentAddressedCache<NormalizedFinding[]>({ file: cacheFile, validate: validFindings });
    const startedCold = performance.now();
    const cold = await incrementalScan({
      files,
      cache: coldCache,
      tool: 'arniko-secrets@test',
      ruleset: `arniko-secrets@${pack.version}`,
      config: { decode: true },
      scan: scanOne,
    });
    const coldMs = performance.now() - startedCold;
    expect(cold.scanned).toBe(FILE_COUNT);
    expect(cold.reused).toBe(0);
    expect(coldCache.save()).toBe(true);

    // A new cache object reads only the file: this is the next process.
    const warmCache = new ContentAddressedCache<NormalizedFinding[]>({ file: cacheFile, validate: validFindings });
    expect(warmCache.size).toBe(FILE_COUNT);
    const startedWarm = performance.now();
    const warm = await incrementalScan({
      files,
      cache: warmCache,
      tool: 'arniko-secrets@test',
      ruleset: `arniko-secrets@${pack.version}`,
      config: { decode: true },
      scan: scanOne,
    });
    const warmMs = performance.now() - startedWarm;

    const speedup = coldMs / warmMs;
    // Printed, not just asserted: the figure is the evidence for the claim.
    console.log(
      `warm-rerun budget: cold ${coldMs.toFixed(1)} ms, warm ${warmMs.toFixed(1)} ms, ` +
        `${speedup.toFixed(1)}x over ${FILE_COUNT} files`
    );

    expect(warm.reused).toBe(FILE_COUNT);
    expect(warm.scanned).toBe(0);
    // Zero stale: the warm answer is the cold answer, finding for finding.
    expect(warm.findings).toEqual(cold.findings);
    expect(speedup).toBeGreaterThanOrEqual(5);
  });

  it('rescans the one file that changed and keeps the other 199', async () => {
    const edited = files[42] as IncrementalFile;
    const changed = `${edited.content}\nconst aws_rotated = "${token(random(999), 32)}";`;
    writeFileSync(edited.path, changed);
    const tree = files.map((entry, index) =>
      index === 42 ? { path: entry.path, content: changed } : entry
    );

    const cache = new ContentAddressedCache<NormalizedFinding[]>({ file: cacheFile, validate: validFindings });
    const scanned: string[] = [];
    const result = await incrementalScan({
      files: tree,
      cache,
      tool: 'arniko-secrets@test',
      ruleset: `arniko-secrets@${pack.version}`,
      config: { decode: true },
      scan: (entry) => {
        scanned.push(entry.path);
        return scanOne(entry);
      },
    });

    expect(scanned).toEqual([edited.path]);
    expect(result.scanned).toBe(1);
    expect(result.reused).toBe(FILE_COUNT - 1);
  });
});
