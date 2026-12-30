/**
 * Contract tests for the ecosystem-breadth adapters.
 *
 * Every adapter here is driven through a stub binary that answers the install
 * probe and then replays a hand-written native report from
 * `tests/fixtures/documentation/`. The fixtures were written from each tool's
 * published output format and were NOT captured from a real run (the README in
 * that directory says so per tool), so these tests prove the spawn, the parse
 * and the mapping, and they say nothing about a live binary.
 *
 * Three contract cases per adapter, and one rule behind all of them:
 *
 * - present: a native report becomes normalised findings with known counts and
 *   severities;
 * - absent: the binary is missing, and the answer is `skipped` with a reason
 *   naming it, never a completed scan with no findings;
 * - malformed: output that is not the tool's document is `failed` with a
 *   failure kind, never an empty finding list.
 *
 * A real binary, when the host has one, gets a lenient smoke test that skips
 * with its reason when it does not.
 *
 * The other four adapters in this set — opengrep, bandit, grype and codeql —
 * were already registered. Their contract cases live in `captured-run.test.ts`
 * and `false-clean-contract.test.ts`, with codeql's documented SARIF in
 * `documentation-shapes.test.ts`; the licence table below covers all ten.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { accessSync, chmodSync, constants, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { resetAvailabilityCache } from '../../src/scanners/availability.js';
import { runTool } from '../../src/scanners/execution.js';
import { blockedReason } from '../../src/scanners/licensing.js';
import { scanners } from '../../src/scanners/index.js';
import { OsvScanner } from '../../src/scanners/osv.js';
import { TOOL_VERSIONS } from '../../src/scanners/versions.js';
import { SyftScanner } from '../../src/scanners/syft.js';
import { GosecScanner } from '../../src/scanners/gosec.js';
import { DetektScanner } from '../../src/scanners/detekt.js';
import { SpotBugsScanner } from '../../src/scanners/spotbugs.js';
import { ScorecardScanner } from '../../src/scanners/scorecard.js';
import type { ScanResult } from '../../src/types/index.js';

const documented = (path: string): string =>
  readFileSync(new URL(`../fixtures/documentation/${path}`, import.meta.url), 'utf8');

let binDir: string;

beforeAll(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-ecosystem-'));
  mkdirSync(join(binDir, 'detekt-reports'));
  mkdirSync(join(binDir, 'spotbugs-reports'));
});

afterAll(() => {
  rmSync(binDir, { recursive: true, force: true });
});

beforeEach(() => {
  // The availability probe caches per invocation for the life of the process;
  // a test that ran `absent-<tool>` must not answer the next one from that cache.
  resetAvailabilityCache();
});

interface StubOptions {
  versionArgs?: string[];
  payload?: string;
  exitCode?: number;
  /** The version line the stub answers the probe with. */
  version?: string;
  /** The flag whose next argv entry is the file the tool writes its report to. */
  reportFlag?: string;
}

/**
 * A stub binary: answers the version probe, then replays one payload on stdout
 * or into the report file the adapter named.
 */
function writeStub(name: string, options: StubOptions = {}): string {
  const payloadPath = join(binDir, `${name}.payload`);
  writeFileSync(payloadPath, options.payload ?? '');
  const versionChecks = (options.versionArgs ?? ['--version']).map((arg) => `[ "$a" = "${arg}" ]`).join(' || ');

  const emit = options.reportFlag
    ? `out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "${options.reportFlag}" ]; then out="$a"; fi
  prev="$a"
done
if [ -n "$out" ]; then
  case "$out" in sarif:*) out="\${out#sarif:}" ;; esac
  cat "${payloadPath}" > "$out"
fi
`
    : `cat "${payloadPath}"
`;

  const bin = join(binDir, name);
  writeFileSync(
    bin,
    `#!/bin/sh
for a in "$@"; do
  if ${versionChecks || 'false'}; then echo "${options.version ?? 'stub 1.0.0'}"; exit 0; fi
done
${emit}exit ${options.exitCode ?? 0}
`
  );
  chmodSync(bin, 0o755);
  return bin;
}

interface Subject {
  tool: string;
  fixture: string;
  versionArgs?: string[];
  reportFlag?: string;
  /** The expected severities, in the order the fixture reports them. */
  severities: string[];
  run: (binary: string) => Promise<ScanResult>;
}

const TARGET = { type: 'codebase' as const, identifier: 'tests/fixtures/scan' };

const subjects: Subject[] = [
  {
    tool: 'osv-scanner',
    fixture: 'osv-scanner/osv.json',
    severities: ['high', 'medium', 'critical'],
    run: (binary) => new OsvScanner({ binary }).run(TARGET),
  },
  {
    tool: 'syft',
    fixture: 'syft/syft.cdx.json',
    severities: ['info', 'info', 'info'],
    run: (binary) => new SyftScanner({ binary }).run(TARGET),
  },
  {
    tool: 'gosec',
    fixture: 'gosec/gosec.json',
    severities: ['high', 'medium', 'low'],
    run: (binary) => new GosecScanner({ binary }).run(TARGET),
  },
  {
    tool: 'detekt',
    fixture: 'detekt/detekt.sarif',
    reportFlag: '--report',
    severities: ['medium', 'high'],
    run: (binary) => new DetektScanner({ binary, reportDir: join(binDir, 'detekt-reports') }).run(TARGET),
  },
  {
    tool: 'spotbugs',
    fixture: 'spotbugs/spotbugs.xml',
    versionArgs: ['-version'],
    reportFlag: '-output',
    severities: ['high', 'medium', 'low'],
    run: (binary) => new SpotBugsScanner({ binary, reportDir: join(binDir, 'spotbugs-reports') }).run(TARGET),
  },
  {
    tool: 'scorecard',
    fixture: 'scorecard/scorecard.json',
    severities: ['critical', 'medium', 'info'],
    run: (binary) => new ScorecardScanner({ binary }).run(TARGET),
  },
];

describe.each(subjects)('$tool adapter contract', (subject) => {
  it('present: parses its native report into normalised findings', async () => {
    const binary = writeStub(subject.tool, {
      payload: documented(subject.fixture),
      version: TOOL_VERSIONS[subject.tool]?.min,
      ...(subject.versionArgs ? { versionArgs: subject.versionArgs } : {}),
      ...(subject.reportFlag ? { reportFlag: subject.reportFlag } : {}),
    });

    const result = await subject.run(binary);

    expect(result.status).toBe('completed');
    expect(result.findings.map((finding) => finding.severity)).toEqual(subject.severities);
    expect(result.findings.every((finding) => finding.tool === subject.tool)).toBe(true);
    expect(result.findings.every((finding) => finding.title.length > 0 && finding.description.length > 0)).toBe(true);
  }, 20_000);

  it('absent: reports the missing binary explicitly, never a clean scan', async () => {
    // A path that does not exist, so the probe fails whatever the host has
    // installed under the tool's own name on PATH.
    const missing = join(binDir, `absent-${subject.tool}`);

    const result = await subject.run(missing);

    expect(result.status).toBe('skipped');
    expect(result.findings).toEqual([]);
    expect(result.reason).toContain('not found');
    expect(result.reason).toContain(missing);
  }, 20_000);

  it('malformed: a document that is not the tool\'s report is a failed run', async () => {
    const binary = writeStub(`${subject.tool}-malformed`, {
      payload: 'this is not any scanner report',
      version: TOOL_VERSIONS[subject.tool]?.min,
      ...(subject.versionArgs ? { versionArgs: subject.versionArgs } : {}),
      ...(subject.reportFlag ? { reportFlag: subject.reportFlag } : {}),
    });

    const result = await subject.run(binary);

    expect(result.status).toBe('failed');
    expect(result.findings).toEqual([]);
    expect(result.failureKind).toBe('parse_error');
    expect(result.error ?? result.reason).toBeTruthy();
  }, 20_000);
});

describe('exit codes that carry a report', () => {
  it('osv-scanner exits 1 with its report and the findings are kept', async () => {
    const binary = writeStub('osv-scanner-exit1', {
      payload: documented('osv-scanner/osv.json'),
      exitCode: 1,
    });
    const result = await new OsvScanner({ binary }).run(TARGET);
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(3);
  }, 20_000);

  it('gosec exits 1 with its report and the findings are kept', async () => {
    const binary = writeStub('gosec-exit1', { payload: documented('gosec/gosec.json'), exitCode: 1 });
    const result = await new GosecScanner({ binary }).run(TARGET);
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(3);
  }, 20_000);

  it('detekt exits 3 at the max-issues threshold and the findings are kept', async () => {
    const binary = writeStub('detekt-exit3', {
      payload: documented('detekt/detekt.sarif'),
      reportFlag: '--report',
      exitCode: 3,
    });
    const result = await new DetektScanner({ binary, reportDir: join(binDir, 'detekt-reports') }).run(TARGET);
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(2);
  }, 20_000);

  it('detekt exit 2 is a configuration error, so a report beside it does not rescue the run', async () => {
    const binary = writeStub('detekt-exit2', {
      payload: documented('detekt/detekt.sarif'),
      reportFlag: '--report',
      exitCode: 2,
    });
    const result = await new DetektScanner({ binary, reportDir: join(binDir, 'detekt-reports') }).run(TARGET);
    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('exit_nonzero');
  }, 20_000);
});

/** True when `binary` is an executable on this host's PATH. */
function onPath(binary: string): boolean {
  return (process.env['PATH'] ?? '').split(delimiter).some((directory) => {
    if (!directory) return false;
    try {
      accessSync(join(directory, binary), constants.X_OK);
      return true;
    } catch {
      return false;
    }
  });
}

const realRuns: Array<{ tool: string; run: (binary: string) => Promise<ScanResult> }> = [
  { tool: 'osv-scanner', run: (binary) => new OsvScanner({ binary, timeoutMs: 20_000 }).run(TARGET) },
  { tool: 'syft', run: (binary) => new SyftScanner({ binary, timeoutMs: 20_000 }).run(TARGET) },
  { tool: 'gosec', run: (binary) => new GosecScanner({ binary, timeoutMs: 20_000 }).run(TARGET) },
  {
    tool: 'detekt',
    run: (binary) =>
      new DetektScanner({ binary, timeoutMs: 20_000, reportDir: join(binDir, 'detekt-reports') }).run(TARGET),
  },
  {
    tool: 'spotbugs',
    run: (binary) =>
      new SpotBugsScanner({ binary, timeoutMs: 20_000, reportDir: join(binDir, 'spotbugs-reports') }).run(TARGET),
  },
  { tool: 'scorecard', run: (binary) => new ScorecardScanner({ binary, timeoutMs: 20_000 }).run(TARGET) },
];

describe('a real binary, when this host has one', () => {
  for (const real of realRuns) {
    it.skipIf(!onPath(real.tool))(
      `${real.tool}: runs against the fixture tree without throwing or answering silently`,
      async () => {
        const result = await real.run(real.tool);
        expect(result.tool).toBe(real.tool);
        // Whatever the tool does with this tree, a run that did not complete
        // has to say why; only a completed run may be quiet.
        if (result.status !== 'completed') expect(result.reason ?? result.error).toBeTruthy();
      },
      60_000
    );
  }
});

describe('bounded output', () => {
  it('stops a tool that writes past the cap and reports a failed run', async () => {
    const bin = join(binDir, 'chatty');
    writeFileSync(bin, '#!/bin/sh\nwhile :; do printf "0123456789"; done\n');
    chmodSync(bin, 0o755);

    const run = await runTool(
      {
        tool: 'chatty',
        bin,
        args: [],
        signals: { ran: [0], report: 'stdout', empty: () => false },
        maxOutputBytes: 1_000,
        timeoutMs: 10_000,
      },
      (text) => text
    );

    expect(run.outcome).toBe('failed');
    if (run.outcome === 'failed') {
      expect(run.reason).toContain('more than 1000 bytes');
      expect(run.failureKind).toBe('internal');
    }
  }, 20_000);
});

describe('licence metadata for the adapter set', () => {
  // The ten adapters this work item covers, whether they existed before it or
  // arrived with it. Each one's licence is a registry fact, and the metadata is
  // part of the contract: a tool with no recorded licence is not permitted by
  // default in a hosted deployment.
  const tools = [
    'osv-scanner',
    'syft',
    'grype',
    'bandit',
    'gosec',
    'detekt',
    'spotbugs',
    'scorecard',
    'opengrep',
    'codeql',
  ];

  it('registers every tool with an SPDX id and a CLI transport', () => {
    for (const tool of tools) {
      const entry = scanners[tool];
      expect(entry, tool).toBeDefined();
      expect(entry?.licence.spdx, tool).toBeTruthy();
      expect(entry?.transport, tool).toBe('cli');
    }
  });

  it('marks CodeQL opt-in and nothing else in the set', () => {
    expect(scanners['codeql']?.licence.optIn).toBe(true);
    for (const tool of tools.filter((candidate) => candidate !== 'codeql')) {
      expect(scanners[tool]?.licence.optIn, tool).toBeFalsy();
    }
  });

  it('refuses CodeQL in a hosted deployment and runs the rest', () => {
    expect(blockedReason('codeql', scanners['codeql']?.licence, 'hosted')).toContain('CodeQL');
    for (const tool of tools.filter((candidate) => candidate !== 'codeql')) {
      expect(blockedReason(tool, scanners[tool]?.licence, 'hosted'), tool).toBeUndefined();
    }
  });

  it('records SpotBugs as an LGPL process boundary with a written hosted position', () => {
    expect(scanners['spotbugs']?.licence).toMatchObject({ spdx: 'LGPL-2.1-only', hostable: true });
    expect(scanners['spotbugs']?.licence.hostedNote).toMatch(/separate JVM/);
  });
});
