/**
 * A cross-platform stand-in for the `opengrep` CLI.
 *
 * The old fixtures wrote a `#!/bin/sh` script with a colon-joined `PATH`. That
 * works on a POSIX runner and fails every scanner-dependent assertion on
 * Windows: there is no `/bin/sh`, no executable bit and `:` is not the path
 * separator. A Node script is executable on both platforms; the Windows shim is
 * a `.cmd` launcher because Node cannot exec a batch file without a shell (see
 * `src/scanners/toolProcess.ts`).
 *
 * The stub ignores its arguments and always writes one document. The version
 * probe only needs exit 0, and the scan needs the report, so one answer serves
 * both and no argument ever has to survive `cmd.exe` parsing.
 */

import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

/** Creates a directory holding a callable `opengrep` and returns its path. */
export function fakeOpenGrep(report: unknown): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-fake-opengrep-'));
  const script = join(directory, 'opengrep-stub.cjs');
  const body = `process.stdout.write(${JSON.stringify(JSON.stringify(report))});\n`;
  writeFileSync(script, body);
  if (process.platform === 'win32') {
    // `%~dp0` is the directory holding this launcher, quoted by cmd itself.
    writeFileSync(join(directory, 'opengrep.cmd'), `@echo off\r\nnode "%~dp0opengrep-stub.cjs"\r\n`);
  } else {
    const executable = join(directory, 'opengrep');
    writeFileSync(executable, `#!/usr/bin/env node\n${body}`);
    chmodSync(executable, 0o755);
  }
  return directory;
}

/**
 * Just the two `PATH` spellings, joined by the platform's separator. Returning
 * only these leaves the caller's other environment overrides (an empty database
 * URL, a forced log level) untouched.
 */
export function scannerPathEnv(directory: string, env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const current = env.PATH ?? env.Path ?? '';
  const value = `${directory}${delimiter}${current}`;
  return { PATH: value, Path: value };
}
