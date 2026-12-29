/**
 * The in-process IaC scanner.
 *
 * Checkov is a CLI Arniko shells out to. This is the same job done in our own
 * process, against our own check pack, so a tree with no Checkov binary still
 * gets its Terraform, Terraform state, Kubernetes, Dockerfile, CloudFormation,
 * ARM templates, exported Azure resources, Cloud Asset Inventory exports and IAM
 * policy documents judged — and so
 * the result carries the accounting Checkov's exit status cannot: which files
 * were read, which could not be, and which checks could not decide.
 *
 * The adapter never reports `completed` over a tree it read nothing from. A
 * target with no IaC file is `skipped` with that reason, and a target whose every
 * candidate file failed to parse is `failed` — both are the false-clean class
 * this product exists not to ship.
 */

import crypto from 'node:crypto';
import { scanInfrastructure, shippedChecks } from '../iac/index.js';
import type { IacFramework, IacScanResult } from '../iac/types.js';
import type { ScanFinding, ScanResult, ScanSeverity, ScanTarget, ScanTool } from '../types/index.js';
import { findingFingerprint, sortFindings, withFingerprint } from './deterministic.js';

export interface IacConfig {
  /** Restrict the scan to one framework. */
  framework?: IacFramework;
  /** A directory holding check files, to run a subset. */
  packDirectory?: string;
  /** Check ids this run skips. */
  excludeRules?: string[];
  /** Absolute files a target selection chose; when set, only these are read. */
  files?: string[];
  [key: string]: unknown;
}

const SEVERITY: Record<string, ScanSeverity> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  info: 'info',
};

export class ArnikoIacScanner {
  private readonly config: IacConfig;

  constructor(config: IacConfig = {}) {
    this.config = config;
  }

  /** The orchestrator's entry point; `scan` is the name the rest of the product uses. */
  async run(target: ScanTarget): Promise<ScanResult> {
    return this.scan(target);
  }

  /**
   * Runs the pack against a directory.
   *
   * Findings are the failed checks, one per resource, and `metadata` carries the
   * counts including the unknown and the skipped, so a consumer can see what the
   * scan could not decide without reading the console.
   */
  async scan(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    const started = Date.now();
    const scanId = crypto.randomUUID();
    const tool: ScanTool = 'arniko-iac';

    let result: IacScanResult;
    try {
      result = scanInfrastructure({
        target: target.identifier,
        ...(this.config.framework ? { framework: this.config.framework } : {}),
        ...(this.config.packDirectory ? { pack: shippedChecks() } : {}),
        ...(this.config.excludeRules ? { excludeRules: this.config.excludeRules } : {}),
        ...(this.config.files ? { files: this.config.files } : {}),
      });
    } catch (error) {
      return {
        scanId,
        status: 'failed',
        tool,
        target,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - started,
        error: error instanceof Error ? error.message : String(error),
        failureKind: 'internal',
      };
    }

    const findings = sortFindings(
      result.results
        .filter((entry) => entry.status === 'failed')
        .map<ScanFinding>((entry) => {
          const fingerprint = findingFingerprint({
            tool,
            ruleId: entry.checkId,
            file: entry.resource?.file,
            line: entry.resource?.line,
            discriminator: entry.resource?.address,
          });
          const finding: ScanFinding = {
            id: [tool, entry.checkId, entry.resource?.file ?? '', String(entry.resource?.line ?? ''), entry.resource?.address ?? ''].join(':'),
            tool,
            severity: SEVERITY[entry.severity] ?? 'medium',
            title: entry.name,
            description: entry.reason ?? entry.name,
            remediation: entry.guideline,
            ruleId: entry.checkId,
            category: entry.category,
            location: {
              file: entry.resource?.file,
              line: entry.resource?.line,
            },
            evidence: {
              resource: entry.resource?.address,
              evaluatedKeys: entry.evaluatedKeys,
              ...(entry.checkovId ? { checkovId: entry.checkovId } : {}),
              framework: entry.framework,
            },
            timestamp: startedAt,
            metadata: {
              framework: entry.framework,
              ...(entry.checkovId ? { checkovId: entry.checkovId } : {}),
              fingerprint,
            },
          };
          return withFingerprint(finding, { discriminator: entry.resource?.address });
        })
    );

    const completedAt = new Date();
    const counts = result.counts;

    // The discriminator is resources, not files. A directory holding one
    // `package.json` counted as a file and came back `completed` with nothing in
    // it, which reads as a clean scan of an infrastructure tree.
    if (counts.files === 0) {
      return {
        scanId,
        status: 'skipped',
        tool,
        target,
        findings: [],
        startedAt,
        completedAt,
        durationMs: Date.now() - started,
        reason: 'no Terraform, Terraform state, Kubernetes, Dockerfile, CloudFormation or IAM policy file under the target',
        metadata: this.countsMetadata(counts, result),
      };
    }

    if (counts.resources === 0 && result.graph.unreadable.length === 0) {
      return {
        scanId,
        status: 'skipped',
        tool,
        target,
        findings: [],
        startedAt,
        completedAt,
        durationMs: Date.now() - started,
        reason: 'the infrastructure files under the target hold no resource a check can be run against',
        metadata: this.countsMetadata(counts, result),
      };
    }

    if (counts.resources === 0 && result.graph.unreadable.length > 0) {
      return {
        scanId,
        status: 'failed',
        tool,
        target,
        findings: [],
        startedAt,
        completedAt,
        durationMs: Date.now() - started,
        error: `every infrastructure file under the target failed to parse: ${result.graph.unreadable
          .slice(0, 3)
          .map((entry) => `${entry.path} (${entry.reason})`)
          .join('; ')}`,
        failureKind: 'parse_error',
        metadata: this.countsMetadata(counts, result),
      };
    }

    return {
      scanId,
      status: 'completed',
      tool,
      target,
      findings,
      startedAt,
      completedAt,
      durationMs: Date.now() - started,
      metadata: this.countsMetadata(counts, result),
    };
  }

  private countsMetadata(counts: IacScanResult['counts'], result: IacScanResult): Record<string, unknown> {
    return {
      resources: counts.resources,
      files: counts.files,
      checks: counts.checks,
      passed: counts.passed,
      failed: counts.failed,
      unknown: counts.unknown,
      skipped: counts.skipped,
      needsCredentials: counts.needsCredentials,
      probesConsidered: result.probesConsidered,
      probes: result.probes,
      sources: result.graph.sources,
      unreadable: result.graph.unreadable,
      excluded: result.graph.excluded,
      /** Every check outcome, so a consumer can see what was decided and what was not. */
      results: result.results,
    };
  }
}
