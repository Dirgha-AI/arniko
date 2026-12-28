#!/usr/bin/env node
/**
 * Record the exact engine fingerprint for an opengrep run: the binary path and
 * SHA-256, the version stdout, the argv the wrapper passes, and the resolved
 * rule packs with their digests.
 *
 *   node --import tsx scripts/scanner-fingerprint.ts [--out <path>] [--binary <path>] [--cli <path>]
 *
 * The argv is captured from a real scan: a shim named `opengrep` sits first on
 * PATH, logs the arguments the wrapper hands it, and execs the real binary.
 * That keeps the fingerprint tied to what the wrapper actually runs instead of
 * a hand-copied flag list that can drift from it.
 */

import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = fileURLToPath(new URL('..', import.meta.url));

function argument(name: string, fallback: string | null): string | null {
  const index = process.argv.indexOf(name);
  if (index === -1) return fallback;
  return process.argv[index + 1] ?? fallback;
}

function resolveBinary(explicit: string | null): string {
  if (explicit) {
    const path = resolve(explicit);
    if (!existsSync(path)) throw new Error(`opengrep binary not found at ${path}`);
    return path;
  }
  const envBinary = process.env.ARNIKO_OPENGREP_BIN;
  if (envBinary && existsSync(envBinary)) return resolve(envBinary);
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, 'opengrep');
    if (existsSync(candidate)) return candidate;
  }
  throw new Error('opengrep not found: pass --binary, set ARNIKO_OPENGREP_BIN, or put it on PATH');
}

function sha256File(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function normalize(text: string, binaryPath: string, target: string): string {
  return text
    .split(binaryPath)
    .join('<opengrep>')
    .split(target)
    .join('<target>')
    .split(REPO)
    .join('<repo>');
}

const outPath = resolve(argument('--out', join(REPO, 'benchmark', 'engine-fingerprint.json')) as string);
const cliPath = resolve(argument('--cli', join(REPO, 'dist', 'cli.js')) as string);
if (!existsSync(cliPath)) {
  throw new Error(`built CLI not found at ${cliPath}; run pnpm build first`);
}
const binaryPath = resolveBinary(argument('--binary', null));

const binaryStat = statSync(binaryPath);
const binarySha256 = sha256File(binaryPath);

const versionRun = spawnSync(binaryPath, ['--version'], { encoding: 'utf8', timeout: 60_000 });
const version = {
  argv: ['--version'],
  stdout: (versionRun.stdout ?? '').trim(),
  stderr: (versionRun.stderr ?? '').trim(),
  exitCode: versionRun.status,
};

const work = mkdtempSync(join(tmpdir(), 'arniko-fingerprint-'));
try {
  const probe = join(work, 'probe');
  mkdirSync(probe);
  writeFileSync(
    join(probe, 'app.py'),
    'import os\n\n\ndef read_file(name):\n    return open(os.path.join("/tmp", name)).read()\n',
  );
  writeFileSync(
    join(probe, 'App.java'),
    'class App {\n  String read(String name) throws Exception {\n    return new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("/tmp", name)));\n  }\n}\n',
  );
  const shimDir = join(work, 'bin');
  mkdirSync(shimDir);
  const argvLog = join(work, 'argv.txt');
  const shim = join(shimDir, 'opengrep');
  writeFileSync(
    shim,
    `#!/bin/sh\nprintf '%s\\n' "$@" >> "${argvLog}"\nprintf '%s\\n' '--END--' >> "${argvLog}"\nexec "${binaryPath}" "$@"\n`,
  );
  chmodSync(shim, 0o755);
  const scanOut = join(work, 'scan.json');
  const scan = spawnSync(
    process.execPath,
    [cliPath, 'scan', '--tools', 'opengrep', '--target', probe, '--format', 'json', '-o', scanOut],
    {
      encoding: 'utf8',
      timeout: 600_000,
      env: { ...process.env, PATH: `${shimDir}${delimiter}${process.env.PATH ?? ''}` },
    },
  );
  if (!existsSync(scanOut)) {
    throw new Error(`probe scan wrote no report (exit ${scan.status}): ${(scan.stderr ?? '').slice(0, 400)}`);
  }
  const invocations: string[][] = [];
  let current: string[] = [];
  for (const line of readFileSync(argvLog, 'utf8').split('\n')) {
    if (line === '--END--') {
      invocations.push(current);
      current = [];
      continue;
    }
    if (line.length === 0) continue;
    current.push(line);
  }
  const normalizedInvocations = invocations
    .filter((argv) => argv.length > 0 && !(argv.length === 1 && argv[0] === '--version'))
    .map((argv) => argv.map((token) => normalize(token, binaryPath, probe)));
  const flags = [...new Set(normalizedInvocations.flat().filter((token) => token.startsWith('--')))];
  const doc = JSON.parse(readFileSync(scanOut, 'utf8')) as {
    ruleSets?: { packs?: Array<Record<string, unknown>> };
    scanners?: Array<Record<string, unknown>>;
  };
  const packs = (doc.ruleSets?.packs ?? []).map((pack) => ({
    id: pack.id,
    version: pack.version,
    digest: pack.digest,
    rules: pack.rules,
    locator: typeof pack.locator === 'string' ? normalize(pack.locator, binaryPath, probe) : pack.locator,
  }));
  const scanner = (doc.scanners ?? []).find((entry) => entry.id === 'opengrep');

  const headRun = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: REPO, encoding: 'utf8' });
  const statusRun = spawnSync('git', ['status', '--porcelain', '--', 'src', 'rules', 'scripts'], {
    cwd: REPO,
    encoding: 'utf8',
  });

  const fingerprint = {
    schema: 1,
    engine: 'opengrep',
    platform: `${process.platform}-${process.arch}`,
    binary: {
      name: 'opengrep',
      path: '<opengrep>',
      sha256: binarySha256,
      size: binaryStat.size,
    },
    version,
    scan: {
      invocations: normalizedInvocations,
      flags,
    },
    packs,
    scannerVersion: scanner?.version ?? null,
    code: {
      head: (headRun.stdout ?? '').trim() || null,
      dirty: (statusRun.stdout ?? '').trim().length > 0,
    },
    generatedAt: new Date().toISOString(),
  };

  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, `${JSON.stringify(fingerprint, null, 2)}\n`);
  console.log(`wrote ${outPath}`);
  console.log(`  binary sha256 ${binarySha256}`);
  console.log(`  version ${version.stdout}`);
  console.log(`  packs ${packs.length}`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
