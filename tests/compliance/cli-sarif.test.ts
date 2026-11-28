/**
 * The CLI's SARIF output is what a user uploads as evidence, so the control
 * mappings have to be in it. This runs the real CLI against a stand-in `opengrep`
 * on PATH that prints the captured run in `tests/fixtures/output/opengrep/opengrep.json`,
 * then reads the SARIF the CLI wrote.
 */

import { spawnSync } from 'node:child_process';
import { chmod, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

/** Runs the CLI with an extra directory on PATH, keeping stdout whatever the exit code. */
function runCli(args: string[], binDirectory: string): string {
  const result = spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, PATH: `${binDirectory}:${process.env['PATH'] ?? ''}` },
  });
  if (typeof result.stdout !== 'string' || result.stdout === '') {
    throw new Error(`CLI wrote no stdout (exit ${result.status}): ${result.stderr}`);
  }
  return result.stdout;
}

interface SarifDocument {
  runs: Array<{
    tool: { driver: { name: string; rules: Array<{ id: string; properties?: { compliance?: Record<string, string[]> } }> } };
    results: Array<{ ruleId: string }>;
  }>;
}

describe('arniko scan --format sarif', () => {
  it('keeps a scanner finding’s class through the orchestrator into the SARIF', async () => {
    const binDirectory = await mkdtemp(join(tmpdir(), 'arniko-fake-trivy-'));
    const trivy = join(binDirectory, 'trivy');
    // A CVE with no CweIDs: the class on the finding is the only thing that can
    // map it, and the orchestrator has to carry it.
    const report = {
      SchemaVersion: 2,
      Results: [
        {
          Target: 'package-lock.json',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2021-44228',
              PkgName: 'log4j-core',
              InstalledVersion: '2.14.0',
              FixedVersion: '2.15.0',
              Severity: 'CRITICAL',
              Title: 'Remote code execution in log4j-core',
            },
          ],
        },
      ],
    };
    await writeFile(
      trivy,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "Version: 0.56.0"; exit 0; fi
cat <<'JSON'
${JSON.stringify(report)}
JSON
exit 0
`,
    );
    await chmod(trivy, 0o755);

    const stdout = runCli(['scan', '--tools', 'trivy', '--format', 'sarif', '--target', 'tests/fixtures/scan'], binDirectory);

    const document = JSON.parse(stdout.slice(stdout.indexOf('{'))) as SarifDocument;
    const rule = document.runs[0]?.tool.driver.rules[0];
    expect(rule?.properties?.compliance).toEqual({
      soc2: ['CC7.1'],
      iso27001: ['A.8.8'],
      'pci-dss': ['6.3.3'],
      nis2: ['Art.21(2)(d)', 'Art.21(3)'],
      iec62443: ['62443-4-2 CR 7.8'],
      'nist800-53': ['RA-5', 'SI-2'],
    });
  }, 180_000);

  it('carries control mappings from a scanner finding into the SARIF it writes', async () => {
    const binDirectory = await mkdtemp(join(tmpdir(), 'arniko-fake-bin-'));
    const opengrep = join(binDirectory, 'opengrep');
    await writeFile(
      opengrep,
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.50.0"; exit 0; fi
cat "${join(repoRoot, 'tests/fixtures/output/opengrep/opengrep.json')}"
exit 0
`,
    );
    await chmod(opengrep, 0o755);

    const stdout = runCli(['scan', '--tools', 'opengrep', '--format', 'sarif', '--target', 'tests/fixtures/scan'], binDirectory);

    const start = stdout.indexOf('{');
    expect(start).toBeGreaterThanOrEqual(0);
    const document = JSON.parse(stdout.slice(start)) as SarifDocument;

    const run = document.runs[0];
    expect(run?.tool.driver.name).toBe('arniko');
    expect(run?.results.length).toBeGreaterThan(0);

    // The captured finding carries `CWE-798: Use of Hard-coded Credentials`, so
    // this only passes if the CLI's SARIF went through the control mappings.
    const hardcodedCredentials = run?.tool.driver.rules.find((rule) => rule.id.startsWith('CWE-798'));
    expect(hardcodedCredentials, 'no CWE-798 rule in the SARIF output').toBeDefined();
    expect(hardcodedCredentials?.properties?.compliance).toEqual({
      soc2: ['CC6.1', 'CC6.8'],
      iso27001: ['A.8.5', 'A.8.12'],
      'pci-dss': ['8.3.1'],
      nis2: ['Art.21(2)(i)'],
      iec62443: ['62443-4-2 CR 1.5'],
      'nist800-53': ['IA-5', 'AC-2'],
    });

    const shellTrue = run?.tool.driver.rules.find((rule) => rule.id.startsWith('CWE-78'));
    expect(shellTrue?.properties?.compliance?.['pci-dss']).toEqual(['6.2.4']);
  }, 180_000);
});
