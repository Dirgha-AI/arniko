/**
 * Snyk shell interpolation: a path or image reference must reach the CLI as one
 * argument, never through a shell, so shell metacharacters in a target stay
 * literal text and cannot execute commands.
 */

import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { resetAvailabilityCache } from '../../src/scanners/availability.js';
import { SnykScanner } from '../../src/scanners/snyk.js';

let binDir: string;
let markers: string[];
let argsLog: string;
let originalPath: string | undefined;

beforeEach(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-snyk-stub-'));
  argsLog = join(binDir, 'args.log');
  originalPath = process.env['PATH'];
  const binary = join(binDir, 'snyk');
  writeFileSync(
    binary,
    `#!/bin/sh
printf '%s\\n' "$@" >> "${argsLog}"
printf '---\\n' >> "${argsLog}"
if [ "$1" = "version" ]; then echo "1.1293.0"; exit 0; fi
if [ "$1" = "monitor" ]; then echo '{"id":"monitor-1"}'; exit 0; fi
if [ "$1" = "container" ]; then echo '{"vulnerabilities":[]}'; exit 0; fi
if [ "$1" = "iac" ]; then echo '{"infrastructureAsCodeIssues":[]}'; exit 0; fi
exit 1
`
  );
  chmodSync(binary, 0o755);
  process.env['PATH'] = `${binDir}:${originalPath ?? ''}`;
  resetAvailabilityCache();
});

afterEach(() => {
  process.env['PATH'] = originalPath;
  rmSync(binDir, { recursive: true, force: true });
  resetAvailabilityCache();
});

describe('snyk CLI arguments are not interpreted by a shell', () => {
  it('monitorProject passes a shell-shaped path literally', async () => {
    const marker = join(binDir, 'monitor-pwned');
    const path = `proj$(touch ${marker})`;
    const scanner = new SnykScanner({ orgId: 'org-1' });
    const result = await scanner.monitorProject(path);
    expect(result).toEqual({ id: 'monitor-1' });
    expect(existsSync(marker)).toBe(false);
    const log = readFileSync(argsLog, 'utf8');
    expect(log).toContain(`--file=${path}`);
    expect(log).toContain('--org=org-1');
  });

  it('container scans pass the image reference literally', async () => {
    const marker = join(binDir, 'container-pwned');
    const image = `alpine; touch ${marker}`;
    const scanner = new SnykScanner({ orgId: 'org-1' });
    const result = await scanner.run({ type: 'docker', identifier: image } as never);
    expect(result).toBeTruthy();
    expect(existsSync(marker)).toBe(false);
    const log = readFileSync(argsLog, 'utf8');
    expect(log).toContain(image);
  });

  it('IaC scans pass the path literally', async () => {
    const marker = join(binDir, 'iac-pwned');
    const path = `infra; touch ${marker}`;
    const scanner = new SnykScanner({});
    const result = await scanner.run({ type: 'iac', identifier: path } as never);
    expect(result).toBeTruthy();
    expect(existsSync(marker)).toBe(false);
    const log = readFileSync(argsLog, 'utf8');
    expect(log).toContain(path);
  });
});
