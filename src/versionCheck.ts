/**
 * The automatic version check.
 *
 * After a command finishes, the CLI asks the package registry whether a newer
 * release exists and prints one line to stderr when it does. The answer is
 * cached for a day under `~/.arniko/version-check.json`, so a machine makes at
 * most one request per day, and the request has a short timeout: a slow or
 * offline registry never delays a scan. `SEMGREP_ENABLE_VERSION_CHECK=0` (or
 * `ARNIKO_ENABLE_VERSION_CHECK=0`) turns the check off completely — no request,
 * no cache read, no notice. The check never changes an exit code.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

export const VERSION_CHECK_ENV = 'SEMGREP_ENABLE_VERSION_CHECK';
export const ARNIKO_VERSION_CHECK_ENV = 'ARNIKO_ENABLE_VERSION_CHECK';
export const VERSION_CHECK_URL = 'https://registry.npmjs.org/@dirgha/arniko/latest';
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const FETCH_TIMEOUT_MS = 800;

/** False when the operator turned the check off; true otherwise. */
export function versionCheckEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  for (const name of [VERSION_CHECK_ENV, ARNIKO_VERSION_CHECK_ENV]) {
    const raw = env[name];
    if (raw === undefined) continue;
    const value = raw.trim().toLowerCase();
    if (value === '0' || value === 'false' || value === 'off' || value === 'no') return false;
    if (value === '1' || value === 'true' || value === 'on' || value === 'yes') return true;
  }
  return true;
}

/** True when a test runner is driving the process, so the check stays quiet. */
export function underTestRunner(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env['NODE_ENV'] === 'test') return true;
  for (const name of ['VITEST', 'NODE_TEST_CONTEXT', 'JEST_WORKER_ID']) {
    if (env[name] !== undefined && env[name] !== '') return true;
  }
  return false;
}

export function versionCheckCachePath(env: NodeJS.ProcessEnv = process.env): string {
  const home = env['HOME'] || env['USERPROFILE'] || homedir();
  return join(home, '.arniko', 'version-check.json');
}

/** Numeric comparison of dotted versions; a suffix after `-` sorts before the release. */
export function compareVersions(a: string, b: string): number {
  const parse = (version: string): { parts: number[]; prerelease: boolean } => {
    const [core, ...rest] = version.trim().replace(/^v/, '').split('-');
    const parts = (core ?? '').split('.').map((part) => {
      const value = Number.parseInt(part, 10);
      return Number.isFinite(value) ? value : 0;
    });
    return { parts, prerelease: rest.length > 0 };
  };
  const left = parse(a);
  const right = parse(b);
  const length = Math.max(left.parts.length, right.parts.length);
  for (let index = 0; index < length; index++) {
    const delta = (left.parts[index] ?? 0) - (right.parts[index] ?? 0);
    if (delta !== 0) return delta > 0 ? 1 : -1;
  }
  if (left.prerelease !== right.prerelease) return left.prerelease ? -1 : 1;
  return 0;
}

export interface VersionCheckResult {
  latest: string | null;
  notice: string | null;
}

export interface VersionCheckOptions {
  current: string;
  env?: NodeJS.ProcessEnv;
  cachePath?: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
  timeoutMs?: number;
}

/**
 * Asks the registry (or the day-old cache) for the latest release and returns
 * the notice when it is newer than `current`. Never throws.
 */
export async function checkForNewerVersion(options: VersionCheckOptions): Promise<VersionCheckResult> {
  const env = options.env ?? process.env;
  if (!versionCheckEnabled(env)) return { latest: null, notice: null };
  const cachePath = options.cachePath ?? versionCheckCachePath(env);
  const now = (options.now ?? Date.now)();
  let latest: string | null = null;
  let cached = false;
  try {
    const stored = JSON.parse(readFileSync(cachePath, 'utf8')) as { latest?: unknown; checkedAt?: unknown };
    if (
      typeof stored.latest === 'string' &&
      typeof stored.checkedAt === 'number' &&
      now >= stored.checkedAt &&
      now - stored.checkedAt < CACHE_TTL_MS
    ) {
      latest = stored.latest;
      cached = true;
    }
  } catch {
    // No cache, or one that does not parse: ask the registry below.
  }
  if (!cached) {
    const fetchImpl = options.fetchImpl ?? fetch;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? FETCH_TIMEOUT_MS);
    try {
      const response = await fetchImpl(VERSION_CHECK_URL, {
        signal: controller.signal,
        headers: { accept: 'application/json' },
      });
      if (response.ok) {
        const body = (await response.json()) as { version?: unknown };
        if (typeof body.version === 'string' && /^\d+\.\d+\.\d+/.test(body.version)) latest = body.version;
      }
    } catch {
      // Offline, slow or refused: no notice, and the attempt is cached below.
    } finally {
      clearTimeout(timer);
    }
    try {
      mkdirSync(dirname(cachePath), { recursive: true });
      writeFileSync(cachePath, JSON.stringify({ checkedAt: now, latest }));
    } catch {
      // A read-only home is not an error for a scan.
    }
  }
  if (latest === null || compareVersions(latest, options.current) <= 0) return { latest, notice: null };
  return {
    latest,
    notice: `A newer version of arniko is available: ${latest} (you have ${options.current}).`,
  };
}
