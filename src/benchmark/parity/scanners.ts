/**
 * The scanners the parity benchmark can ask, and how their answers are recorded.
 *
 * Every adapter is the product's own, run through the same `ScanResult` contract
 * a scan uses: the credential detector, the dependency matcher, the IaC check
 * pack and the Opengrep adapter. A missing external binary is a `skipped` run
 * with the tool's reason, never an empty `completed` one, and the scorer treats
 * it as a scanner that could not answer rather than as a clean tree.
 *
 * The record written for a run is deliberately narrower than `ScanResult`:
 * status, reason, the scanner's rule and location per finding, and the rule
 * packs by id/version/digest. Timestamps, durations, scan ids and absolute paths
 * are dropped, which is what makes two runs byte-identical.
 */

import { isAbsolute, relative, resolve, sep } from 'node:path';
import type { ScanFinding, ScanResult } from '../../types/index.js';
import { SecretsScanner } from '../../secrets/index.js';
import { ArnikoIacScanner } from '../../scanners/arnikoIac.js';
import { DependencyScanner } from '../../scanners/dependencies.js';
import { OpenGrepScanner } from '../../scanners/opengrep.js';
import type { ParityFinding, ParityRulePack, ParityScanner, ParityScannerMeta, ScannerContext, ScannerRun } from './types.js';

/** What each scanner answers for, and how it reaches its tool. */
export const PARITY_SCANNERS: ParityScannerMeta[] = [
  {
    id: 'arniko-secrets',
    label: 'Arniko credential detector',
    transport: 'in-process',
    covers: ['secret'],
  },
  {
    id: 'dependencies',
    label: 'Arniko dependency matcher',
    transport: 'in-process',
    covers: ['vuln-package'],
  },
  {
    id: 'opengrep',
    label: 'Opengrep code analysis',
    transport: 'external',
    covers: ['sast'],
  },
  {
    id: 'arniko-iac',
    label: 'Arniko infrastructure checks',
    transport: 'in-process',
    covers: ['iac', 'container'],
  },
];

/** Metadata for a scanner id; a caller that names an unregistered id is a configuration error. */
export function scannerMeta(id: string): ParityScannerMeta | undefined {
  return PARITY_SCANNERS.find((entry) => entry.id === id);
}

/** A finding's path relative to the scanned tree, with `/` separators. */
export function normalisePath(file: string | undefined, tree: string): string | null {
  if (!file) return null;
  const absolute = isAbsolute(file) ? file : resolve(tree, file);
  const rel = relative(tree, absolute);
  if (rel === '') return null;
  if (rel.startsWith('..') || isAbsolute(rel)) {
    // A scanner that reports a path outside the tree is recorded by name only:
    // the absolute path is a checkout location and would differ per run.
    return `<outside>/${absolute.split(/[\\/]/).pop() ?? 'unknown'}`;
  }
  return rel.split(sep).join('/');
}

/** Rule packs stripped to what is reproducible: id, version, digest. No locator path. */
function rulePacks(metadata: Record<string, unknown> | undefined): ParityRulePack[] {
  const raw = metadata?.['rulePacks'];
  if (!Array.isArray(raw)) return [];
  const packs: ParityRulePack[] = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== 'object') continue;
    const record = entry as { id?: unknown; version?: unknown; digest?: unknown };
    if (typeof record.id !== 'string' || record.id === '') continue;
    packs.push({
      id: record.id,
      version: typeof record.version === 'string' ? record.version : null,
      digest: typeof record.digest === 'string' ? record.digest : null,
    });
  }
  return packs.sort((a, b) => a.id.localeCompare(b.id));
}

function findingOf(scanner: string, finding: ScanFinding, tree: string): ParityFinding {
  return {
    scanner,
    rule: finding.ruleId ?? null,
    severity: finding.severity,
    file: normalisePath(finding.location?.file, tree),
    line: finding.location?.line ?? null,
    title: finding.title,
    cwe: finding.cwe ?? null,
  };
}

function compareFindings(a: ParityFinding, b: ParityFinding): number {
  return (
    (a.rule ?? '').localeCompare(b.rule ?? '') ||
    (a.file ?? '').localeCompare(b.file ?? '') ||
    (a.line ?? 0) - (b.line ?? 0) ||
    a.title.localeCompare(b.title)
  );
}

/**
 * One adapter's `ScanResult` as the benchmark records it.
 *
 * `reason` falls back to the adapter's error so a failed run always says why,
 * and the tree path is replaced with a placeholder: a reason that quoted it
 * would make two runs on two machines differ.
 */
export function normaliseScanResult(scanner: string, tree: string, result: ScanResult): ScannerRun {
  const status: ScannerRun['status'] = result.status === 'completed' ? 'completed' : result.status === 'skipped' ? 'skipped' : 'failed';
  const reason = result.reason ?? result.error ?? null;
  return {
    scanner,
    status,
    reason: reason === null ? null : reason.split(tree).join('<tree>'),
    findings: result.findings.map((finding) => findingOf(scanner, finding, tree)).sort(compareFindings),
    rulePacks: rulePacks(result.metadata),
  };
}

function failed(scanner: string, error: unknown): ScannerRun {
  return {
    scanner,
    status: 'failed',
    reason: `the adapter threw: ${error instanceof Error ? error.message : String(error)}`,
    findings: [],
    rulePacks: [],
  };
}

/** The credential detector over a tree. */
class SecretsAdapter implements ParityScanner {
  readonly id = 'arniko-secrets';
  private readonly scanner = new SecretsScanner();

  async run(tree: string, _context: ScannerContext): Promise<ScannerRun> {
    try {
      return normaliseScanResult(this.id, tree, await this.scanner.run({ type: 'codebase', identifier: tree }));
    } catch (error) {
      return failed(this.id, error);
    }
  }
}

/** The IaC check pack over a tree; it also reads Dockerfiles, so it answers `container`. */
class IacAdapter implements ParityScanner {
  readonly id = 'arniko-iac';
  private readonly scanner = new ArnikoIacScanner();

  async run(tree: string, _context: ScannerContext): Promise<ScannerRun> {
    try {
      return normaliseScanResult(this.id, tree, await this.scanner.run({ type: 'config', identifier: tree }));
    } catch (error) {
      return failed(this.id, error);
    }
  }
}

/** The dependency matcher over a tree, against the run's advisory database. */
class DependenciesAdapter implements ParityScanner {
  readonly id = 'dependencies';
  private readonly scanner: DependencyScanner;

  constructor(context: ScannerContext) {
    this.scanner = new DependencyScanner({
      databasePath: context.advisoryDatabase,
      // The benchmark is not a freshness test: the database is built from a
      // pinned local fixture, whose read date is a checkout mtime. Age is
      // reported by the database's own tests, not scored here.
      maxAgeDays: 36500,
    });
  }

  async run(tree: string, context: ScannerContext): Promise<ScannerRun> {
    try {
      const result = normaliseScanResult(this.id, tree, await this.scanner.run({ type: 'codebase', identifier: tree }));
      // The database lives in a per-run temporary directory; a reason that
      // quoted it would make two runs differ.
      if (context.advisoryDatabase && result.reason) {
        result.reason = result.reason.split(context.advisoryDatabase).join('<advisory-db>');
      }
      return result;
    } catch (error) {
      return failed(this.id, error);
    }
  }
}

/** The Opengrep adapter; a missing binary arrives as `skipped` with its reason. */
class OpenGrepAdapter implements ParityScanner {
  readonly id = 'opengrep';
  private readonly scanner = new OpenGrepScanner();

  async run(tree: string, _context: ScannerContext): Promise<ScannerRun> {
    try {
      return normaliseScanResult(this.id, tree, await this.scanner.run({ type: 'codebase', identifier: tree }));
    } catch (error) {
      return failed(this.id, error);
    }
  }
}

/** Every real adapter, keyed by id, built for one run's context. */
export function createParityScanners(context: ScannerContext): Map<string, ParityScanner> {
  return new Map<string, ParityScanner>([
    ['arniko-secrets', new SecretsAdapter()],
    ['dependencies', new DependenciesAdapter(context)],
    ['opengrep', new OpenGrepAdapter()],
    ['arniko-iac', new IacAdapter()],
  ]);
}
