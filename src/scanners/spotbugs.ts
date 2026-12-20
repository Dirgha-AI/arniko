/**
 * SpotBugs adapter: JVM bytecode analysis through its XML report.
 *
 * SpotBugs writes its report to a file (`-output <path>`), so the adapter
 * declares a file report and reads what the wrapper wrote. Its exit code is 0
 * for a completed analysis whether or not it found bugs; `-exitcode` is what
 * would make findings nonzero, and it is deliberately not passed, because a
 * nonzero exit has to mean a broken run.
 *
 * The XML carries `BugInstance` records with a `type`, a `priority` (1 high, 2
 * medium, 3 low) and a `rank` (1-20, the finer ordering). The rank decides the
 * severity when it is there, because priority collapses every scary bug into
 * one bucket; a record with neither is `info` rather than a guess.
 *
 * SpotBugs is LGPL-2.1 and runs as a separate JVM process. Arniko invokes the
 * installed binary and ships none of it.
 *
 * Requires: SpotBugs (https://spotbugs.readthedocs.io/en/latest/installing.html).
 */

import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { XMLParser } from 'fast-xml-parser';
import { probeOnce } from './availability.js';
import { failedResult, normaliseSeverity, skippedResult } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import type { ScanFinding, ScanResult, ScanSeverity, ScanTarget } from '../types/index.js';

interface XmlBugInstance {
  '@_type'?: string;
  '@_priority'?: string;
  '@_rank'?: string;
  '@_category'?: string;
  ShortMessage?: unknown;
  LongMessage?: unknown;
  Class?: unknown;
  SourceLine?: unknown;
  [key: string]: unknown;
}

export interface SpotBugsScannerConfig {
  binary?: string;
  /** Where the XML report is written. Defaults to a fresh scratch directory. */
  reportDir?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  /** `-effort:max` and friends, one argv entry each, placed before the target. */
  extraArgs?: string[];
}

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  isArray: (name) => name === 'BugInstance' || name === 'SourceLine',
});

export class SpotBugsScanner {
  private readonly config: SpotBugsScannerConfig;

  constructor(config: SpotBugsScannerConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'spotbugs';
  }

  async checkInstalled(): Promise<boolean> {
    // The JVM launcher takes a single-dash flag; `--version` is not its grammar.
    return probeOnce(this.binary, ['-version'], 30_000);
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    if (!(await this.checkInstalled())) {
      return skippedResult(
        'spotbugs',
        target,
        startedAt,
        `SpotBugs CLI not found (checked \`${this.binary} -version\`); install from https://spotbugs.readthedocs.io/en/latest/installing.html`
      );
    }

    const ownDir = this.config.reportDir ? undefined : mkdtempSync(join(tmpdir(), 'arniko-spotbugs-'));
    const reportDir = this.config.reportDir ?? ownDir!;
    const reportPath = join(reportDir, 'spotbugs.xml');

    try {
      const run = await runTool(
        {
          tool: 'spotbugs',
          bin: this.binary,
          args: this.scanArguments(target.identifier, reportPath),
          signals: SIGNALS['spotbugs'],
          timeoutMs: this.config.timeoutMs,
          env: scannerEnv(),
          ...(this.config.maxOutputBytes === undefined ? {} : { maxOutputBytes: this.config.maxOutputBytes }),
          readReport: () => readFile(reportPath, 'utf8'),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('spotbugs', target, startedAt, run.reason, [], run.failureKind);
      }

      const findings = this.findingsFrom(run.report);
      return {
        scanId: randomUUID(),
        status: 'completed',
        tool: 'spotbugs',
        target,
        findings,
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - startedAt.getTime(),
        metadata: { xmlReport: reportPath, bugs: findings.length },
      };
    } catch (error) {
      return failedResult(
        'spotbugs',
        target,
        startedAt,
        error instanceof Error ? error.message : String(error),
        [],
        'internal'
      );
    } finally {
      if (ownDir) rmSync(ownDir, { recursive: true, force: true });
    }
  }

  /** The report document as BugInstance records, or a thrown error. */
  private readDocument(text: string): XmlBugInstance[] {
    const parsed = parser.parse(text) as { BugCollection?: unknown };
    const collection = parsed?.BugCollection;
    // An empty element comes back as an empty string from the XML parser; it is
    // the tool's own "no bugs" document, not a missing one.
    if (typeof collection === 'string' && collection.trim() === '') return [];
    if (!collection || typeof collection !== 'object' || Array.isArray(collection)) {
      throw new Error('spotbugs report has no BugCollection');
    }
    const bugs = (collection as { BugInstance?: unknown }).BugInstance ?? [];
    if (!Array.isArray(bugs)) throw new Error('spotbugs BugInstance is not a list');
    return bugs as XmlBugInstance[];
  }

  private findingsFrom(bugs: XmlBugInstance[]): ScanFinding[] {
    return bugs.map((bug) => {
      const type = bug['@_type'] ?? 'spotbugs';
      const klass = firstNode(bug.Class);
      const className = attributeOf(klass, '@_classname');
      const sourceLine = firstNode(arrayOf(firstNode(bug.SourceLine) ?? klassField(klass, 'SourceLine')));
      const file = attributeOf(sourceLine, '@_sourcepath');
      const line = numberAttribute(sourceLine, '@_start');
      return {
        id: `${type}:${className ?? '-'}:${line ?? '-'}`,
        tool: 'spotbugs',
        ruleId: type,
        severity: severityOf(bug['@_priority'], bug['@_rank']),
        title: type,
        description: textOf(bug.LongMessage) ?? textOf(bug.ShortMessage) ?? 'SpotBugs bug with no message',
        ...(file ? { location: { file, line } } : {}),
        metadata: {
          priority: bug['@_priority'],
          rank: bug['@_rank'],
          category: bug['@_category'],
          className,
        },
      };
    });
  }

  private scanArguments(targetPath: string, reportPath: string): string[] {
    return ['-textui', '-xml:withMessages', '-output', reportPath, ...(this.config.extraArgs ?? []), targetPath];
  }
}

/** SpotBugs rank buckets: 1-4 scary, 5-9 troubling, 10-14 concerning, 15-20 style. */
function severityOf(priority?: string, rank?: string): ScanSeverity {
  const ranked = rank === undefined ? Number.NaN : Number(rank);
  if (Number.isFinite(ranked)) {
    if (ranked <= 4) return normaliseSeverity('high');
    if (ranked <= 9) return normaliseSeverity('medium');
    if (ranked <= 14) return normaliseSeverity('low');
    return normaliseSeverity('info');
  }
  switch (priority) {
    case '1':
      return normaliseSeverity('high');
    case '2':
      return normaliseSeverity('medium');
    case '3':
      return normaliseSeverity('low');
    default:
      return normaliseSeverity('info');
  }
}

function arrayOf(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function firstNode(value: unknown): unknown {
  return arrayOf(value)[0];
}

function klassField(klass: unknown, field: string): unknown {
  return klass && typeof klass === 'object' ? (klass as Record<string, unknown>)[field] : undefined;
}

function attributeOf(node: unknown, attribute: string): string | undefined {
  const value = node && typeof node === 'object' ? (node as Record<string, unknown>)[attribute] : undefined;
  return typeof value === 'string' || typeof value === 'number' ? String(value) : undefined;
}

function numberAttribute(node: unknown, attribute: string): number | undefined {
  const value = attributeOf(node, attribute);
  const parsed = value === undefined ? Number.NaN : Number(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

/** The text of a node, whether the parser gave a string or a `#text` object. */
function textOf(node: unknown): string | undefined {
  const first = firstNode(node);
  if (typeof first === 'string') return first;
  if (typeof first === 'number') return String(first);
  if (first && typeof first === 'object') {
    const text = (first as Record<string, unknown>)['#text'];
    if (text !== undefined) return textOf(text);
  }
  return undefined;
}

export function createSpotBugsScanner(config: SpotBugsScannerConfig = {}): SpotBugsScanner {
  return new SpotBugsScanner(config);
}
