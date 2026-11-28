/**
 * Third-party checks as one scanner in a normal scan.
 *
 * The adapter is thin on purpose: `src/extensions` owns loading, evaluation and
 * its outcome vocabulary, so a check reports the same statuses a built-in adapter
 * does. Three mappings are worth stating:
 *
 * - No check bundle is `skipped` with the path it looked in, never `completed`
 *   with zero findings.
 * - A bundle with a document that does not validate is `failed` with the issues
 *   named, because half a policy applied silently is worse than none.
 * - Checks that had nothing to read stay visible in the result's reason, so a
 *   scan cannot read as "policy applied, nothing found" when the policy never ran.
 */

import { promises as fs } from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { BaseScanner } from './baseScanner.js';
import { failedResult, skippedResult } from './contract.js';
import { loadCheckSet, runCheckSet } from '../extensions/runner.js';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';

/** Where a check bundle is read from, in the order a user expects. */
export const CHECKS_ENV = 'ARNIKO_CHECKS';

export interface ExtensionChecksConfig {
  [key: string]: unknown;
  /** Directory of `*.check.yaml` and `*.check.mjs` files. */
  dir?: string;
  maxFiles?: number;
  maxFileBytes?: number;
  timeoutMs?: number;
}

function configuredDirectory(config: ExtensionChecksConfig, target: ScanTarget): string {
  if (typeof config.dir === 'string' && config.dir.length > 0) return path.resolve(config.dir);
  const fromEnv = process.env[CHECKS_ENV];
  if (fromEnv) return path.resolve(fromEnv);
  return path.join(path.resolve(target.identifier), '.arniko', 'checks');
}

export class ExtensionChecksScanner extends BaseScanner {
  protected override config: ExtensionChecksConfig;

  constructor(config: ExtensionChecksConfig = {}) {
    super('custom', config);
    this.config = config;
  }

  protected get binaryName(): string {
    return 'arniko-check';
  }

  protected get versionFlag(): string {
    return '--version';
  }

  /** Nothing to install: the checks run in this process. */
  protected override async checkInstalled(): Promise<boolean> {
    return true;
  }

  protected async executeScan(_scanId: string, target: ScanTarget, startTime: number): Promise<ScanResult> {
    return this.scan(target, startTime);
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    return this.scan(target, Date.now());
  }

  private async scan(target: ScanTarget, startTime: number): Promise<ScanResult> {
    const directory = configuredDirectory(this.config, target);

    let isDirectory = false;
    try {
      isDirectory = (await fs.stat(directory)).isDirectory();
    } catch {
      return skippedResult(
        'custom',
        target,
        startTime,
        `no check bundle at ${directory}; write checks there or point ${CHECKS_ENV} at one`
      );
    }
    if (!isDirectory) {
      return skippedResult('custom', target, startTime, `the check bundle path ${directory} is not a directory`);
    }

    const set = await loadCheckSet(directory);
    const run = await runCheckSet(set, target.identifier, {
      maxFiles: this.config.maxFiles,
      maxFileBytes: this.config.maxFileBytes,
      timeoutMs: this.config.timeoutMs,
    });

    const summary = run.checks.map((check) => ({
      id: check.id,
      status: check.status,
      findings: check.findings.length,
      files: check.examined.files,
      documents: check.examined.documents,
      reason: check.reason,
    }));

    if (run.status === 'failed') {
      return {
        ...failedResult('custom', target, startTime, run.reason ?? 'the check bundle failed', run.findings, run.failureKind),
        metadata: { checks: summary, directory },
      };
    }
    if (run.status === 'skipped') {
      return {
        ...skippedResult('custom', target, startTime, run.reason ?? 'no check had anything to read'),
        metadata: { checks: summary, directory },
      };
    }

    const completedAt = new Date();
    const findings: ScanFinding[] = run.findings;
    return {
      scanId: randomUUID(),
      status: 'completed',
      tool: 'custom',
      target,
      findings,
      startedAt: new Date(startTime),
      completedAt,
      durationMs: completedAt.getTime() - startTime,
      reason: run.reason,
      metadata: { checks: summary, directory },
    };
  }
}
