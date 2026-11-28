/**
 * Shared plumbing for the testbed suite.
 *
 * Everything here exists so a test can name what it expects in product terms:
 * a copy of a fixture, a binary that is really installed, the manifest the image
 * baked, the built CLI run as a child process.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = join(dirname(dirname(dirname(fileURLToPath(import.meta.url)))));
export const FIXTURES = join(import.meta.dirname, 'fixtures');
export const CLI = join(REPO_ROOT, 'dist', 'cli.js');
export const DIST_BUILT = existsSync(CLI);

export interface TestbedManifest {
  image: string;
  built_at: string;
  build: { llm_scanners: boolean; databases: boolean };
  node: { pin: string | null; reported: string };
  pnpm: { pin: string | null; reported: string | null };
  tools: Array<{
    name: string;
    binary: string;
    version_args: string[];
    pin: string | null;
    install: string;
    license: string;
    reported: string | null;
  }>;
  databases: Record<
    string,
    { baked: boolean; path: string; updated_at: string | null; reason?: string; refresh?: string }
  >;
  refresh: { script: string; volume: string };
  excluded: Record<string, string>;
}

/** Baked into the image: the tools, the pins, the build switches. */
const IMAGE_MANIFEST = process.env['ARNIKO_TESTBED_MANIFEST'] ?? '/etc/arniko/testbed.json';
/**
 * Written by the refresh script, inside the database volume. It describes the
 * data in the volume, which may be newer than the image; the image manifest
 * describes what is installed, which the volume cannot change.
 */
const VOLUME_MANIFEST = '/var/lib/arniko/db/testbed.json';

function readManifest(path: string): TestbedManifest | null {
  if (!existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as TestbedManifest;
  } catch {
    return null;
  }
}

/**
 * The manifest for this run: the image's record of what is installed, with the
 * database dates taken from the volume when a refresh has written newer ones.
 */
export function testbedManifest(): TestbedManifest | null {
  const image = readManifest(IMAGE_MANIFEST);
  const volume = readManifest(VOLUME_MANIFEST);
  if (!image) return volume;
  if (!volume?.databases) return image;
  return { ...image, databases: volume.databases };
}

export const IN_TESTBED = testbedManifest() !== null;

/** Whether a binary answers on PATH at all. */
export function hasBinary(name: string): boolean {
  try {
    execFileSync('sh', ['-c', `command -v ${name}`], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

/**
 * What a binary prints when asked for its version — stdout, stderr, exit status.
 *
 * The raw text, not an extracted number: scanners format their version output
 * differently (`grype 0.122.1`, `Version: 0.76.2`, `1.186.0`), and some print a
 * banner first, so the assertion that matters is whether the pinned version is
 * in the output.
 */
export function versionOutput(
  name: string,
  args: string[] = ['--version'],
): { output: string; status: number | null } {
  const result = spawnSync(name, args, {
    encoding: 'utf8',
    timeout: 180_000,
    // promptfoo refuses to open its default database while a test runner's
    // environment is inherited, and it is right to: a test must not touch the
    // user's store. Give it an in-memory one for this probe.
    env: { ...process.env, IS_TESTING: 'true', PROMPTFOO_CONFIG_DIR: tmpdir() },
  });
  return { output: `${result.stdout ?? ''}${result.stderr ?? ''}`, status: result.status };
}

/** A disposable copy of a fixture tree, so a scanner never writes into tests/. */
export function copyFixture(name: string): { path: string; cleanup: () => void } {
  const source = join(FIXTURES, name);
  const destination = mkdtempSync(join(tmpdir(), `arniko-e2e-${name}-`));
  cpSync(source, destination, { recursive: true });
  return { path: destination, cleanup: () => rmSync(destination, { recursive: true, force: true }) };
}

export interface CliResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** The built CLI as a caller runs it, not the source through tsx. */
export function runCli(args: string[], options: { cwd?: string; env?: NodeJS.ProcessEnv; timeoutMs?: number } = {}): CliResult {
  const result = spawnSync(process.execPath, [CLI, ...args], {
    cwd: options.cwd ?? REPO_ROOT,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: options.timeoutMs ?? 300_000,
    env: { ...process.env, ...options.env },
  });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

/** Names what is missing, so a failing assertion reads as a diagnosis. */
export function missingBinaries(names: string[]): string[] {
  return names.filter((name) => !hasBinary(name));
}
