/**
 * Deterministic ordering and fingerprints for the in-process scanners.
 *
 * A finding's identity is its rule and its place. The scanners that run in this
 * process already derive their ids from that, but an array built while walking a
 * tree, a pack or a lockfile can still arrive in an order that depends on how
 * the work was scheduled. Sorting the result and attaching a fingerprint derived
 * from the same identity makes a rerun byte-identical and lets a consumer
 * suppress a finding across runs without relying on its position.
 *
 * The fingerprint hashes only fields the scanner chose: tool, rule, file, line,
 * column and a scanner-specific discriminator (a resource address, a blob id, a
 * decode chain). No credential value ever enters it.
 */

import { createHash } from 'node:crypto';
import type { ScanFinding } from '../types/index.js';

export interface FingerprintParts {
  tool: string;
  ruleId?: string | undefined;
  file?: string | undefined;
  line?: number | undefined;
  column?: number | undefined;
  /** Extra stable identity a scanner owns, such as a resource address. */
  discriminator?: string | undefined;
}

/** `sha256:` plus the digest of the finding's stable identity. */
export function findingFingerprint(parts: FingerprintParts): string {
  const material = [
    parts.tool,
    parts.ruleId ?? '',
    parts.file ?? '',
    parts.line === undefined ? '' : String(parts.line),
    parts.column === undefined ? '' : String(parts.column),
    parts.discriminator ?? '',
  ].join('\u0000');
  return `sha256:${createHash('sha256').update(material, 'utf8').digest('hex')}`;
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Orders findings by the fields that identify them, not by arrival order. */
export function compareFindings(a: ScanFinding, b: ScanFinding): number {
  const byTool = compareText(a.tool, b.tool);
  if (byTool !== 0) return byTool;
  const byFile = compareText(a.location?.file ?? '', b.location?.file ?? '');
  if (byFile !== 0) return byFile;
  const byLine = (a.location?.line ?? 0) - (b.location?.line ?? 0);
  if (byLine !== 0) return byLine;
  const byColumn = (a.location?.column ?? 0) - (b.location?.column ?? 0);
  if (byColumn !== 0) return byColumn;
  const byRule = compareText(a.ruleId ?? '', b.ruleId ?? '');
  if (byRule !== 0) return byRule;
  const byId = compareText(a.id, b.id);
  if (byId !== 0) return byId;
  return compareText(a.title, b.title);
}

/** Returns a sorted copy, leaving the scanner's own array untouched. */
export function sortFindings(findings: readonly ScanFinding[]): ScanFinding[] {
  return [...findings].sort(compareFindings);
}

/** Attaches the fingerprint to a finding's metadata, preserving existing keys. */
export function withFingerprint(finding: ScanFinding, parts: Omit<FingerprintParts, 'tool' | 'ruleId' | 'file' | 'line' | 'column'> = {}): ScanFinding {
  // A scanner that already decided its own identity keeps it. The secrets
  // scanner names a credential by what it is, not by where it sat, so its
  // fingerprint survives a moved line and is the one its baseline stores; a
  // location-based digest would make every move look like a new secret.
  if (typeof finding.metadata?.['fingerprint'] === 'string') return finding;
  return {
    ...finding,
    metadata: {
      ...(finding.metadata ?? {}),
      fingerprint: findingFingerprint({
        tool: finding.tool,
        ruleId: finding.ruleId,
        file: finding.location?.file,
        line: finding.location?.line,
        column: finding.location?.column,
        ...parts,
      }),
    },
  };
}
