/**
 * Container and IaC parity: the unified count is the native count.
 *
 * Each external IaC scanner reports failures in its own document, and the
 * product's claim is that nothing is lost or invented on the way into the
 * unified finding model. The fixtures under `tests/fixtures/iac-parity/` hold
 * three planted misconfigurations (a root Dockerfile on a floating tag, a
 * privileged Kubernetes container, a public S3 ACL) and one hand-written
 * native document per scanner. No scanner binary is needed: the documents are
 * replayed through stub binaries, exactly as `captured-run.test.ts` does with
 * real captures.
 *
 * Every count here is re-derived from the raw document by a counter that knows
 * nothing about the adapter, so a parser that dropped or duplicated a result
 * fails the test rather than agreeing with itself.
 */

import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { resetAvailabilityCache } from '../../src/scanners/availability.js';
import type { ScanFinding, ScanResult } from '../../src/types/index.js';

type Tool = 'trivy' | 'checkov' | 'kics';

const TOOLS: Tool[] = ['trivy', 'checkov', 'kics'];

const TARGET = { type: 'config' as const, identifier: 'tests/fixtures/iac-parity' };

const native = (tool: Tool): string =>
  readFileSync(new URL(`../fixtures/iac-parity/native/${tool}.json`, import.meta.url), 'utf8');

/**
 * The number of failing results in the tool's own document.
 *
 * Written per tool from the published schema and nothing else: trivy lists
 * results per row, checkov lists failed checks per framework block, and kics
 * lists a file entry per issue under each query.
 */
function nativeCount(tool: Tool, document: unknown): number {
  if (tool === 'trivy') {
    const rows = (document as { Results?: Array<Record<string, unknown>> }).Results ?? [];
    return rows.reduce((total, row) => {
      return (
        total +
        ['Vulnerabilities', 'Misconfigurations', 'Secrets'].reduce((count, key) => {
          const list = row[key];
          return count + (Array.isArray(list) ? list.length : 0);
        }, 0)
      );
    }, 0);
  }
  if (tool === 'checkov') {
    const blocks = document as Array<{ results?: { failed_checks?: unknown[] }; failed_checks?: unknown[] }>;
    return blocks.reduce((total, block) => {
      const failed = block.results?.failed_checks ?? block.failed_checks ?? [];
      return total + failed.length;
    }, 0);
  }
  const report = document as { queries?: Array<{ files?: unknown[] }>; total_counter?: number };
  const counted = (report.queries ?? []).reduce((total, query) => total + (query.files ?? []).length, 0);
  // The document's own total must agree with its entries before either is
  // compared with the adapter; a fixture that disagrees with itself proves
  // nothing.
  expect(counted, 'kics total_counter agrees with its query entries').toBe(report.total_counter);
  return counted;
}

/** One expected row per tool: the native count, and the severity histogram it implies. */
const CASES: Array<{ tool: Tool; expected: number; severities: Record<string, number> }> = [
  {
    tool: 'trivy',
    expected: 4,
    // MEDIUM Dockerfile tag, HIGH root user, HIGH privileged pod, CRITICAL public ACL.
    severities: { medium: 1, high: 2, critical: 1 },
  },
  {
    tool: 'checkov',
    expected: 5,
    // HIGH tag, HIGH root, HIGH privileged, CRITICAL public ACL, null → medium versioning.
    severities: { high: 3, critical: 1, medium: 1 },
  },
  {
    tool: 'kics',
    expected: 4,
    // MEDIUM image tag, HIGH root user, HIGH privileged pod, CRITICAL public ACL.
    severities: { medium: 1, high: 2, critical: 1 },
  },
];

async function parse(tool: Tool, text: string): Promise<ScanFinding[]> {
  switch (tool) {
    case 'trivy': {
      const { TrivyScanner } = await import('../../src/scanners/trivy.js');
      return new TrivyScanner({}).parseOutput(text);
    }
    case 'checkov': {
      const { CheckovScanner } = await import('../../src/scanners/checkov.js');
      return new CheckovScanner({}).parseOutput(text);
    }
    case 'kics': {
      const { KicsScanner } = await import('../../src/scanners/kics.js');
      return new KicsScanner({}).parseOutput(text);
    }
  }
}

async function run(tool: Tool, bin?: string, extra: Record<string, unknown> = {}): Promise<ScanResult> {
  switch (tool) {
    case 'trivy': {
      const { TrivyScanner } = await import('../../src/scanners/trivy.js');
      return new TrivyScanner({ ...(bin ? { binary: bin } : {}), ...extra }).run(TARGET);
    }
    case 'checkov': {
      const { CheckovScanner } = await import('../../src/scanners/checkov.js');
      return new CheckovScanner({ ...(bin ? { binary: bin } : {}), ...extra }).run(TARGET);
    }
    case 'kics': {
      const { KicsScanner } = await import('../../src/scanners/kics.js');
      return new KicsScanner({ ...(bin ? { binary: bin } : {}), ...extra }).run(TARGET);
    }
  }
}

/** The severity histogram of a finding set. */
function histogram(findings: ScanFinding[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const finding of findings) counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
  return counts;
}

/** The same document with every list that produced a finding reversed. */
function reversed(tool: Tool, text: string): string {
  const document = JSON.parse(text) as Record<string, unknown>;
  if (tool === 'trivy') {
    const rows = (document['Results'] as Array<Record<string, unknown>>).reverse();
    for (const row of rows) {
      for (const key of ['Vulnerabilities', 'Misconfigurations', 'Secrets']) {
        if (Array.isArray(row[key])) (row[key] as unknown[]).reverse();
      }
    }
  } else if (tool === 'checkov') {
    const blocks = (document as unknown as Array<Record<string, unknown>>).reverse();
    for (const block of blocks) {
      const results = (block['results'] ?? block) as Record<string, unknown>;
      if (Array.isArray(results['failed_checks'])) (results['failed_checks'] as unknown[]).reverse();
    }
  } else {
    const queries = (document['queries'] as Array<Record<string, unknown>>).reverse();
    for (const query of queries) {
      if (Array.isArray(query['files'])) (query['files'] as unknown[]).reverse();
    }
  }
  return JSON.stringify(document);
}

let binDir: string;

beforeAll(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-iac-parity-'));
});

function stub(name: string, script: string): string {
  const bin = join(binDir, name);
  writeFileSync(bin, `#!/bin/sh\n${script}\n`);
  chmodSync(bin, 0o755);
  return bin;
}

/** A stub that answers the install probe, then replays a native document. */
function replay(tool: Tool, name: string, payload: string, exitCode = 0): string {
  if (tool === 'kics') {
    return stub(
      name,
      `if [ "$1" = "version" ]; then echo "v2.1.3"; exit 0; fi
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ] || [ "$prev" = "--output-path" ]; then out="$a"; fi
  prev="$a"
done
cat > "$out/results.json" <<'PAYLOAD'
${payload}
PAYLOAD
exit ${exitCode}`
    );
  }
  const version = tool === 'trivy' ? 'version' : '--version';
  return stub(
    name,
    `if [ "$1" = "${version}" ]; then echo "1.2.3"; exit 0; fi
cat <<'PAYLOAD'
${payload}
PAYLOAD
exit ${exitCode}`
  );
}

/** A stub that answers the install probe and then hangs, for the timeout case. */
function slow(tool: Tool, name: string): string {
  const version = tool === 'checkov' ? '--version' : 'version';
  return stub(
    name,
    `if [ "$1" = "${version}" ]; then echo "1.2.3"; exit 0; fi
exec sleep 30`
  );
}

describe('unified counts match the native documents', () => {
  for (const { tool, expected, severities } of CASES) {
    it(`${tool}: every failing native result becomes exactly one finding`, async () => {
      const document = JSON.parse(native(tool)) as unknown;
      const findings = await parse(tool, native(tool));

      expect(nativeCount(tool, document)).toBe(expected);
      expect(findings.length).toBe(expected);
      // One result, one finding: a duplicated mapping would show here.
      expect(new Set(findings.map((finding) => finding.id)).size).toBe(expected);
    });

    it(`${tool}: normalises every severity onto the five-level scale`, async () => {
      const findings = await parse(tool, native(tool));
      expect(histogram(findings)).toEqual(severities);
      for (const finding of findings) {
        expect(['critical', 'high', 'medium', 'low', 'info']).toContain(finding.severity);
      }
    });

    it(`${tool}: dedup keys are stable across reruns and document order`, async () => {
      const forward = await parse(tool, native(tool));
      const again = await parse(tool, native(tool));
      const backward = await parse(tool, reversed(tool, native(tool)));

      const ids = (findings: ScanFinding[]) => findings.map((finding) => finding.id);
      expect(ids(again)).toEqual(ids(forward));
      expect(new Set(ids(backward))).toEqual(new Set(ids(forward)));
    });

    it(`${tool}: each finding names the fixture file and line its rule fired on`, async () => {
      const findings = await parse(tool, native(tool));
      const files = findings.map((finding) => finding.location?.file ?? '');
      for (const planted of ['Dockerfile', 'privileged-deployment.yaml', 'main.tf']) {
        expect(files.some((file) => file.endsWith(planted)), planted).toBe(true);
      }
      for (const finding of findings) {
        expect(finding.location?.line, finding.title).toBeGreaterThan(0);
        // The key carries the rule and the place, so two results of one rule in
        // two files can never collapse into one.
        expect(finding.id).toContain(String(finding.ruleId ?? finding.metadata?.['ruleId']));
        expect(finding.id).toContain(String(finding.location?.line));
      }
    });
  }
});

describe('the three adapters keep the scanner contract', () => {
  const expected = (tool: Tool): number => CASES.find((entry) => entry.tool === tool)!.expected;

  for (const tool of TOOLS) {
    it(`${tool}: a present binary produces the native findings`, async () => {
      const bin = replay(tool, `${tool}-present`, native(tool), tool === 'kics' ? 50 : 0);
      const result = await run(tool, bin);

      expect(result.status).toBe('completed');
      expect(result.findings.length).toBe(expected(tool));
    }, 20_000);

    it(`${tool}: an absent binary is an explicit skip, never a silent clean run`, async () => {
      resetAvailabilityCache();
      const original = process.env['PATH'];
      process.env['PATH'] = mkdtempSync(join(tmpdir(), 'arniko-empty-path-'));
      try {
        const result = await run(tool);
        expect(result.status).toBe('skipped');
        expect(result.findings).toEqual([]);
        expect(result.reason).toContain(`${tool} CLI not found`);
      } finally {
        process.env['PATH'] = original;
        resetAvailabilityCache();
      }
    }, 20_000);

    it(`${tool}: a malformed document fails instead of reading as clean`, async () => {
      const bin = replay(tool, `${tool}-malformed`, '{"unexpected":true}');
      const result = await run(tool, bin);

      expect(result.status).toBe('failed');
      expect(result.failureKind).toBe('parse_error');
      expect(result.findings).toEqual([]);
    }, 20_000);

    it(`${tool}: a hung scan is a timeout, not a clean run`, async () => {
      const bin = slow(tool, `${tool}-slow`);
      const result = await run(tool, bin, { timeoutMs: 300 });

      expect(result.status).toBe('failed');
      expect(result.failureKind).toBe('timeout');
    }, 20_000);
  }
});

describe('kics states what it could not do', () => {
  it('a document naming files it could not scan is a failed run, not a clean one', async () => {
    const document = JSON.parse(native('kics')) as Record<string, unknown>;
    document['files_failed_to_scan'] = 2;
    document['queries'] = [];
    document['total_counter'] = 0;
    const bin = replay('kics', 'kics-partial', JSON.stringify(document));
    const result = await run('kics', bin);

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toContain('could not scan 2 file(s)');
  }, 20_000);

  it('refuses a report larger than the configured bound instead of reading it', async () => {
    const bin = replay('kics', 'kics-large', native('kics'));
    const result = await run('kics', bin, { maxReportBytes: 16 });

    expect(result.status).toBe('failed');
    expect(result.reason).toContain('over the 16-byte bound');
  }, 20_000);

  it('a document that counts results it does not list is a failed run', async () => {
    const document = JSON.parse(native('kics')) as Record<string, unknown>;
    document['queries'] = [];
    // total_counter stays 4: the document claims results its entries do not hold.
    const bin = replay('kics', 'kics-disagreeing', JSON.stringify(document));
    const result = await run('kics', bin);

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('parse_error');
    expect(result.reason).toContain('reported 4 result(s) but its queries list none');
  }, 20_000);
});
