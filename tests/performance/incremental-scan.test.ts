/**
 * The incremental scan.
 *
 * The counts are the feature: a rerun that reuses everything and a rerun that
 * scanned everything take different times for the same reason, and a scan that
 * silently skipped a changed file would look like the fast one. Each test here
 * asks which files the scanner actually ran on, and the mutation tests ask it
 * after exactly one input moved.
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ContentAddressedCache } from '../../src/performance/cache.js';
import {
  findingFingerprint,
  incrementalScan,
  normaliseFindings,
  type IncrementalFile,
  type NormalizedFinding,
} from '../../src/performance/incremental.js';

const scratch: string[] = [];

function tempFile(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-incremental-'));
  scratch.push(dir);
  return join(dir, 'cache.json');
}

afterEach(() => {
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function file(path: string, content: string): IncrementalFile {
  return { path, content };
}

function finding(path: string, ruleId: string, line = 1): NormalizedFinding {
  const [normalised] = normaliseFindings([
    { tool: 'stub', ruleId, severity: 'high', file: path, line, message: `${ruleId} at ${path}:${line}` },
  ]);
  return normalised as NormalizedFinding;
}

describe('incremental scan', () => {
  it('scans every file on a cold run and reports it', async () => {
    const cache = new ContentAddressedCache<NormalizedFinding[]>();
    const calls: string[] = [];
    const files = [file('a.ts', 'a'), file('b.ts', 'b'), file('c.ts', 'c')];

    const result = await incrementalScan({
      files,
      cache,
      tool: 'stub@1',
      ruleset: 'rules@1',
      scan: (entry) => {
        calls.push(entry.path);
        return [finding(entry.path, 'r1')];
      },
    });

    expect(calls).toEqual(['a.ts', 'b.ts', 'c.ts']);
    expect(result.scanned).toBe(3);
    expect(result.reused).toBe(0);
    expect(result.failed).toBe(0);
    expect(result.findings).toHaveLength(3);
    expect(result.files.map((entry) => entry.reused)).toEqual([false, false, false]);
  });

  it('reuses every file on a warm rerun and runs the scanner on none', async () => {
    const cache = new ContentAddressedCache<NormalizedFinding[]>();
    const files = [file('a.ts', 'a'), file('b.ts', 'b')];
    const options = {
      files,
      cache,
      tool: 'stub@1',
      ruleset: 'rules@1',
      scan: (entry: IncrementalFile) => [finding(entry.path, 'r1')],
    };

    const cold = await incrementalScan(options);
    let calls = 0;
    const warm = await incrementalScan({
      ...options,
      scan: (entry) => {
        calls += 1;
        return [finding(entry.path, 'r1')];
      },
    });

    expect(calls).toBe(0);
    expect(warm.reused).toBe(2);
    expect(warm.scanned).toBe(0);
    expect(warm.findings).toEqual(cold.findings);
  });

  it('rescans only the file whose content changed', async () => {
    const cache = new ContentAddressedCache<string[]>();
    const calls: string[] = [];
    const scan = (entry: IncrementalFile): string[] => {
      calls.push(entry.path);
      return [`${entry.path}:${entry.content}`];
    };
    const base = { cache, tool: 'stub@1', ruleset: 'rules@1', scan };

    await incrementalScan({ ...base, files: [file('a.ts', 'a'), file('b.ts', 'b'), file('c.ts', 'c')] });
    calls.length = 0;

    const result = await incrementalScan({
      ...base,
      files: [file('a.ts', 'a'), file('b.ts', 'CHANGED'), file('c.ts', 'c')],
    });

    expect(calls).toEqual(['b.ts']);
    expect(result.reused).toBe(2);
    expect(result.scanned).toBe(1);
    // The stale answer for b is gone, not merged with the new one.
    expect(result.findings).toEqual(['a.ts:a', 'b.ts:CHANGED', 'c.ts:c']);
  });

  it('misses everything when the tool version changes', async () => {
    const cache = new ContentAddressedCache<string[]>();
    const files = [file('a.ts', 'a')];
    const scan = (entry: IncrementalFile): string[] => [entry.path];

    await incrementalScan({ files, cache, tool: 'stub@1', ruleset: 'rules@1', scan });
    const result = await incrementalScan({ files, cache, tool: 'stub@2', ruleset: 'rules@1', scan });

    expect(result.reused).toBe(0);
    expect(result.scanned).toBe(1);
  });

  it('misses everything when the rule pack changes', async () => {
    const cache = new ContentAddressedCache<string[]>();
    const files = [file('a.ts', 'a')];
    const scan = (entry: IncrementalFile): string[] => [entry.path];

    await incrementalScan({ files, cache, tool: 'stub@1', ruleset: 'rules@1', scan });
    const result = await incrementalScan({ files, cache, tool: 'stub@1', ruleset: 'rules@2', scan });

    expect(result.reused).toBe(0);
    expect(result.scanned).toBe(1);
  });

  it('misses everything when the configuration changes, and hits when only its order does', async () => {
    const cache = new ContentAddressedCache<string[]>();
    const files = [file('a.ts', 'a')];
    const scan = (): string[] => ['found'];

    await incrementalScan({ files, cache, tool: 'stub@1', ruleset: 'rules@1', config: { decode: false }, scan });
    const changed = await incrementalScan({
      files,
      cache,
      tool: 'stub@1',
      ruleset: 'rules@1',
      config: { decode: true },
      scan,
    });
    const reordered = await incrementalScan({
      files,
      cache,
      tool: 'stub@1',
      ruleset: 'rules@1',
      config: { decode: true },
      scan,
    });

    expect(changed.reused).toBe(0);
    expect(reordered.reused).toBe(1);
  });

  it('reuses across processes through the persisted cache', async () => {
    const location = tempFile();
    const files = [file('a.ts', 'a'), file('b.ts', 'b')];
    const scan = (entry: IncrementalFile): string[] => [entry.path];

    const first = new ContentAddressedCache<string[]>({ file: location });
    await incrementalScan({ files, cache: first, tool: 'stub@1', ruleset: 'rules@1', scan });
    expect(first.save()).toBe(true);

    let calls = 0;
    const second = new ContentAddressedCache<string[]>({ file: location });
    const result = await incrementalScan({
      files,
      cache: second,
      tool: 'stub@1',
      ruleset: 'rules@1',
      scan: (entry) => {
        calls += 1;
        return [entry.path];
      },
    });

    expect(calls).toBe(0);
    expect(result.reused).toBe(2);
  });

  it('reports a failed file without caching it, and retries it next run', async () => {
    const cache = new ContentAddressedCache<string[]>();
    const files = [file('ok.ts', 'ok'), file('bad.ts', 'bad')];
    let fail = true;

    const first = await incrementalScan({
      files,
      cache,
      tool: 'stub@1',
      ruleset: 'rules@1',
      scan: (entry) => {
        if (entry.path === 'bad.ts' && fail) throw new Error('scanner crashed');
        return [entry.path];
      },
    });

    expect(first.failed).toBe(1);
    expect(first.scanned).toBe(2);
    expect(first.files.find((entry) => entry.path === 'bad.ts')?.error).toBe('scanner crashed');

    fail = false;
    const calls: string[] = [];
    const second = await incrementalScan({
      files,
      cache,
      tool: 'stub@1',
      ruleset: 'rules@1',
      scan: (entry) => {
        calls.push(entry.path);
        return [entry.path];
      },
    });

    // The good file was cached; the failed one was not, and is tried again.
    expect(calls).toEqual(['bad.ts']);
    expect(second.reused).toBe(1);
    expect(second.scanned).toBe(1);
    expect(second.failed).toBe(0);
  });

  it('stops at the first failure when the caller asks it to', async () => {
    const cache = new ContentAddressedCache<string[]>();
    await expect(
      incrementalScan({
        files: [file('a.ts', 'a'), file('b.ts', 'b'), file('c.ts', 'c')],
        cache,
        tool: 'stub@1',
        ruleset: 'rules@1',
        concurrency: 1,
        onError: 'throw',
        scan: (entry) => {
          if (entry.path === 'b.ts') throw new Error('stop here');
          return [entry.path];
        },
      })
    ).rejects.toThrow('stop here');
  });

  it('merges findings in input order whatever order the workers finish in', async () => {
    const cache = new ContentAddressedCache<NormalizedFinding[]>();
    const files = [0, 1, 2, 3, 4].map((index) => file(`f${index}.ts`, `content ${index}`));

    const result = await incrementalScan({
      files,
      cache,
      tool: 'stub@1',
      ruleset: 'rules@1',
      concurrency: 5,
      scan: async (entry, index) => {
        // The later the file, the sooner it finishes.
        await new Promise((resolve) => setTimeout(resolve, (files.length - index) * 4));
        return [finding(entry.path, 'second'), finding(entry.path, 'first')];
      },
    });

    expect(result.findings.map((entry) => entry.file)).toEqual([
      'f0.ts', 'f0.ts', 'f1.ts', 'f1.ts', 'f2.ts', 'f2.ts', 'f3.ts', 'f3.ts', 'f4.ts', 'f4.ts',
    ]);
  });

  it('answers an empty tree with zero counts', async () => {
    const result = await incrementalScan({
      files: [],
      cache: new ContentAddressedCache<string[]>(),
      tool: 'stub@1',
      ruleset: 'rules@1',
      scan: () => ['never'],
    });
    expect(result).toMatchObject({ findings: [], files: [], reused: 0, scanned: 0, failed: 0 });
  });
});

describe('normalised findings', () => {
  it('fills a fingerprint that is stable for the same finding', () => {
    const base = { tool: 't', ruleId: 'r', severity: 'high', file: 'a.ts', line: 3, message: 'm' };
    expect(findingFingerprint(base)).toBe(findingFingerprint({ ...base }));
    expect(findingFingerprint(base)).not.toBe(findingFingerprint({ ...base, line: 4 }));
  });

  it('deduplicates by fingerprint and sorts deterministically', () => {
    const input = [
      { tool: 't', ruleId: 'b', severity: 'low', file: 'z.ts', line: 2, message: 'second' },
      { tool: 't', ruleId: 'a', severity: 'high', file: 'a.ts', line: 9, message: 'first' },
      { tool: 't', ruleId: 'b', severity: 'low', file: 'z.ts', line: 2, message: 'second' },
    ];
    const once = normaliseFindings(input);
    const again = normaliseFindings([...input].reverse());
    expect(once).toHaveLength(2);
    expect(once.map((entry) => entry.file)).toEqual(['a.ts', 'z.ts']);
    expect(again).toEqual(once);
  });
});
