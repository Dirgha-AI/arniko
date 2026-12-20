/**
 * What each scanner needs before it can run, and whether this host has it.
 *
 * A scanner that is not installed is not a failure of the scan; it is a
 * scanner that will report `skipped` and a deployment that is quietly missing
 * coverage. `/health` says which ones, so the answer is visible without
 * reading a scan's per-scanner outcomes.
 *
 * The probe is a PATH lookup, not a subprocess: twenty `--version` calls on
 * every health check would be a worse problem than the one it reports. It is
 * cached for `PROBE_TTL_MS` so a scrape loop cannot turn into a filesystem
 * scan, and the cache is per-binary so one install shows up on the next probe.
 */

import { scanners as scannerRegistry } from '../scanners/index.js';
import { blockedReason, deploymentFrom, type Deployment } from '../scanners/licensing.js';
import * as fs from 'node:fs';
import * as path from 'node:path';

export type ScannerKind = 'cli' | 'service' | 'builtin';

export interface ScannerPrerequisite {
  kind: ScannerKind;
  /** The executable a CLI scanner invokes, when it invokes one. */
  binary?: string;
  /** Why a service or built-in scanner cannot be probed here. */
  detail?: string;
}

/**
 * Every tool the orchestrator can construct, and what it requires.
 *
 * Service-backed scanners are not probed: whether a Falco or NeMo endpoint
 * answers is a fact about that service, and a health check that opened a
 * socket to every configured endpoint would fail the scanner's own target
 * along with the probe. They report `available: null` and the reason.
 */
export const SCANNER_PREREQUISITES: Record<string, ScannerPrerequisite> = {
  opengrep: { kind: 'cli', binary: 'opengrep' },
  bearer: { kind: 'cli', binary: 'bearer' },
  trivy: { kind: 'cli', binary: 'trivy' },
  trufflehog: { kind: 'cli', binary: 'trufflehog' },
  bandit: { kind: 'cli', binary: 'bandit' },
  betterleaks: { kind: 'cli', binary: 'betterleaks' },
  checkov: { kind: 'cli', binary: 'checkov' },
  kics: { kind: 'cli', binary: 'kics' },
  codeql: { kind: 'cli', binary: 'codeql' },
  grype: { kind: 'cli', binary: 'grype' },
  'osv-scanner': { kind: 'cli', binary: 'osv-scanner' },
  syft: { kind: 'cli', binary: 'syft' },
  scorecard: { kind: 'cli', binary: 'scorecard' },
  gosec: { kind: 'cli', binary: 'gosec' },
  detekt: { kind: 'cli', binary: 'detekt' },
  spotbugs: { kind: 'cli', binary: 'spotbugs' },
  snyk: { kind: 'cli', binary: 'snyk' },
  garak: { kind: 'cli', binary: 'garak' },
  deepteam: { kind: 'cli', binary: 'deepteam' },
  promptfoo: { kind: 'cli', binary: 'promptfoo' },
  'owasp-dependency-check': { kind: 'cli', binary: 'dependency-check' },
  falco: { kind: 'service', detail: 'reports from a Falco gRPC endpoint (FALCO_ENDPOINT)' },
  'llm-guard': { kind: 'service', detail: 'calls a running LLM Guard API' },
  nemoGuardrails: { kind: 'service', detail: 'calls a running NeMo Guardrails server' },
  rebuff: { kind: 'service', detail: 'calls the Rebuff API' },
  socket: { kind: 'service', detail: 'calls the Socket.dev API with a token' },
  vigil: { kind: 'service', detail: 'calls a running Vigil API' },
  purpleLlama: { kind: 'service', detail: 'requires the Llama Guard model endpoint' },
  'agentic-security': { kind: 'builtin', detail: 'runs in-process' },
  'indirect-injection': { kind: 'builtin', detail: 'runs in-process' },
  'tool-attestation': { kind: 'builtin', detail: 'runs in-process' },
  'owasp-llm-top10': { kind: 'builtin', detail: 'runs in-process' },
  'slsa-model': { kind: 'builtin', detail: 'runs in-process' },
};

export interface ScannerStatus {
  scanner: string;
  kind: ScannerKind;
  /** True when the prerequisite is present, false when it is missing, null when it cannot be probed. */
  available: boolean | null;
  /** The executable looked for, or why the scanner is not probed. */
  detail?: string;
}

export const PROBE_TTL_MS = 30_000;

interface CachedProbe {
  present: boolean;
  checkedAt: number;
}

const probeCache = new Map<string, CachedProbe>();

/** Clears the probe cache. Tests call this; production never needs to. */
export function resetScannerProbeCache(): void {
  probeCache.clear();
}

/**
 * The absolute path of `binary` on this host's PATH, or null.
 *
 * POSIX semantics: a candidate must be a regular executable file. On Windows
 * the extensions in `PATHEXT` are tried as well, because `opengrep` on disk is
 * `opengrep.exe` and a probe that says otherwise is wrong.
 */
export function findExecutable(
  binary: string,
  env: NodeJS.ProcessEnv = process.env
): string | null {
  if (!binary) return null;
  const pathValue = env.PATH ?? env.Path ?? '';
  if (!pathValue) return null;

  const extensions =
    process.platform === 'win32'
      ? (env.PATHEXT ?? '.EXE;.CMD;.BAT').split(';').filter(Boolean)
      : [''];

  for (const directory of pathValue.split(path.delimiter)) {
    if (!directory) continue;
    for (const extension of extensions) {
      const candidate = path.join(directory, `${binary}${extension}`);
      try {
        const stat = fs.statSync(candidate);
        if (!stat.isFile()) continue;
        if (process.platform !== 'win32') fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch {
        // Not here, or not executable: try the next directory.
      }
    }
  }
  return null;
}

function isPresent(binary: string, env: NodeJS.ProcessEnv, now: number): boolean {
  const cached = probeCache.get(binary);
  if (cached && now - cached.checkedAt < PROBE_TTL_MS) return cached.present;
  const present = findExecutable(binary, env) !== null;
  probeCache.set(binary, { present, checkedAt: now });
  return present;
}

/**
 * The status of every scanner, or of the ones named.
 *
 * Ordered as declared so two scrapes of the same process produce the same
 * document.
 */
export function describeScanners(
  names: string[] = Object.keys(SCANNER_PREREQUISITES),
  options: { env?: NodeJS.ProcessEnv; now?: number; deployment?: Deployment } = {}
): ScannerStatus[] {
  const env = options.env ?? process.env;
  const now = options.now ?? Date.now();
  const deployment = options.deployment ?? deploymentFrom(env);
  const seen = new Set<string>();

  const statuses: ScannerStatus[] = [];
  for (const scanner of names) {
    if (seen.has(scanner)) continue;
    seen.add(scanner);
    const prerequisite = SCANNER_PREREQUISITES[scanner];
    if (!prerequisite) {
      statuses.push({ scanner, kind: 'builtin', available: null, detail: 'no prerequisite is declared for this adapter' });
      continue;
    }
    // A scanner this deployment may not run is unavailable whatever is on PATH,
    // and the reason names the licence rather than leaving a bare false.
    const blocked = blockedReason(scanner, scannerRegistry[scanner]?.licence, deployment);
    if (blocked) {
      statuses.push({ scanner, kind: prerequisite.kind, available: false, detail: blocked });
      continue;
    }
    if (prerequisite.kind === 'cli' && prerequisite.binary) {
      statuses.push({
        scanner,
        kind: 'cli',
        available: isPresent(prerequisite.binary, env, now),
        detail: prerequisite.binary,
      });
      continue;
    }
    statuses.push({ scanner, kind: prerequisite.kind, available: null, detail: prerequisite.detail });
  }
  return statuses;
}

/** The same information summarised for a health response. */
export function summariseScanners(statuses: ScannerStatus[]): {
  total: number;
  available: number;
  unavailable: number;
  unprobed: number;
  detail: ScannerStatus[];
} {
  let available = 0;
  let unavailable = 0;
  let unprobed = 0;
  for (const status of statuses) {
    if (status.available === true) available += 1;
    else if (status.available === false) unavailable += 1;
    else unprobed += 1;
  }
  return { total: statuses.length, available, unavailable, unprobed, detail: statuses };
}
