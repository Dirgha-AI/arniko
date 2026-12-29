/**
 * The in-process credential scanner.
 *
 * Arniko's own rules, run by Arniko's own code, with no binary and no network by
 * default. It is registered beside betterleaks rather than replacing it: two
 * independent rule sets disagree in useful ways, and a finding says which pack
 * produced it so a reader can tell whose expression fired.
 *
 * Validation is opt-in and off. When it is on, each candidate is put to its
 * provider through `validate.ts`, and the answer is recorded on the finding:
 * `valid` raises the severity to critical, because a live credential is a
 * different event from a credential-shaped string.
 */

import { createHash, randomUUID } from 'node:crypto';
import { relative, resolve } from 'node:path';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { detectFile, detectTree, redact, type DetectResult, type PairedMatch } from './detect.js';
import { describeDecode } from './decode.js';
import { classifySource, materialiseSource, scrubUrl } from './git.js';
import { scanHistory } from './history.js';
import { scanAddedLines } from './addedLines.js';
import { loadSecretPack, SECRET_PACK_ID, SECRET_PACK_LOCATOR, type CompiledPack } from './pack.js';
import { loadGitleaksPack } from './tomlRules.js';
import {
  applySecretBaseline,
  fingerprintFromSecretHash,
  parseSecretBaseline,
  secretHash,
  serializeSecretBaseline,
  writeSecretBaseline,
  type SecretBaseline,
  type SecretBaselineOutcome,
} from './baseline.js';
import { validateSecret, hasProbe } from './validate.js';
import { sortFindings, withFingerprint } from '../scanners/deterministic.js';
import type { HistoryOrigin, ValidationOutcome } from './types.js';

export interface SecretsScannerConfig {
  /** Ask each provider whether a credential is live. Off by default. */
  validation?: boolean;
  /** Requests one run may make, across every provider. */
  validationBudget?: number;
  timeoutMs?: number;
  maxFileBytes?: number;
  exclude?: string[];
  /**
   * Where the pack lives, for a caller testing a pack of its own. A `.toml`
   * path is read by the Gitleaks-compatible loader; anything else is read as
   * Arniko's YAML pack.
   */
  packPath?: string;
  /** A baseline of known secret findings, matched by fingerprint. */
  baselinePath?: string;
  /** Write this run's findings to a baseline file after scanning. */
  baselineWritePath?: string;
  /**
   * Read the target's git history, not only the files it holds now.
   *
   * A target that is a URL is cloned; a target that is a directory is read where
   * it is. History is off by default because it costs a walk over every blob in
   * the repository, and a caller that asks for it gets a result that says what
   * history it read.
   */
  history?: boolean | HistoryLimits;
  /**
   * Unwrap encoded values before matching. On when the pack declares a decode
   * policy; `false` runs the rules over literal text only.
   */
  decode?: boolean;
  /** Rule ids this run skips. */
  excludeRules?: string[];
  /** Absolute files a target selection chose; when set, only these are read. */
  files?: string[];
}

/** How much of a history a scan will read. */
export interface HistoryLimits {
  /**
   * `blobs` walks every reachable blob (the default); `added-lines` walks
   * commit diffs and reports credentials on lines a commit added.
   */
  mode?: 'blobs' | 'added-lines';
  maxBlobs?: number;
  maxBlobBytes?: number;
  maxCommits?: number;
  timeoutMs?: number;
}

const DEFAULT_BUDGET = 50;

function severityRank(severity: ScanFinding['severity']): number {
  return { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[severity] ?? 0;
}

function strongest(a: ScanFinding['severity'], b: ScanFinding['severity']): ScanFinding['severity'] {
  return severityRank(a) >= severityRank(b) ? a : b;
}

/**
 * Turns one detected credential into a finding.
 *
 * The credential is redacted here and nowhere else, so there is exactly one
 * place that decides what may survive into a report.
 */
export function toFinding(entry: PairedMatch, validation?: ValidationOutcome, pack?: CompiledPack): ScanFinding {
  const { match, component } = entry;
  const rule = match.rule;
  const paired = component ? ` Paired with ${component.rule.provider} ${component.rule.id.split('.').pop()}.` : '';
  const validated =
    validation === undefined
      ? ''
      : ` Provider validation: ${validation.status} (${validation.reason}).`;
  const decoded =
    entry.decoded === undefined
      ? ''
      : entry.decodedRuleId === undefined || entry.decodedRuleId === rule.id
        ? ` The file holds this value ${describeDecode(entry.decoded)}; the scan unwrapped it before matching.`
        : ` Its paired value in the file is ${describeDecode(entry.decoded)}; the scan unwrapped it before matching.`;
  const committed = describeCommit(entry);
  const credential = entry.component?.secret ?? entry.match.secret;
  const credentialHash = secretHash(credential);
  // The fingerprint is the credential's, not the line's, and it carries the
  // digest algorithm the rest of the repository writes before a digest, so a
  // reader can tell it from an opaque id.
  const fingerprint = `sha256:${fingerprintFromSecretHash(rule.id, match.file, credentialHash)}`;

  const finding: ScanFinding = {
    // A rule, a place and a blob are one finding. The blob is in the id because
    // a history scan can find the same rule at the same path and line in two
    // different commits, and those are two events.
    id: [rule.id, match.file, String(match.line), ...decodeSuffix(entry), ...blobSuffix(entry)].join(':'),
    tool: 'arniko-secrets',
    // A live credential is critical whatever the format's default was: the
    // provider has just confirmed the secret works.
    severity: validation?.status === 'valid' ? strongest(rule.severity, 'critical') : rule.severity,
    title: rule.description,
    description: `${rule.provider} credential at ${match.file}:${match.line}.${paired}${decoded}${committed}${validated}`.trim(),
    evidence: redact(match.secret),
    location: { file: match.file, line: match.line, column: match.column },
    cwe: rule.cwe[0],
    ruleId: rule.id,
    category: 'secrets',
    ruleSource: {
      id: pack?.id ?? SECRET_PACK_ID,
      origin: pack?.licence === 'LicenseRef-Operator-Supplied' ? 'operator' : 'first-party',
      licence: pack?.licence ?? 'Apache-2.0 OR MPL-2.0',
      redistributable: pack?.redistributable ?? true,
      commercialUse: true,
      ref: pack?.locator ?? SECRET_PACK_LOCATOR,
    },
    metadata: {
      provider: rule.provider,
      confidence: rule.confidence,
      // A hash and a masked preview are safe to store; the credential is not.
      secretHash: credentialHash,
      fingerprint,
      ...(component ? { componentRuleId: component.rule.id } : {}),
      ...(entry.decoded !== undefined
        ? {
            // The chain, outermost first, so a reader can rebuild the value from
            // the file by hand instead of taking the tool's word for it.
            encodedAs: entry.decoded[0]?.encoding,
            decodeSteps: entry.decoded.map((step) => step.encoding),
            encodedLength: entry.decoded[0]?.length,
            ...(entry.decodedRuleId !== undefined ? { encodedRuleId: entry.decodedRuleId } : {}),
          }
        : {}),
      ...(entry.origin !== undefined ? historyMetadata(entry.origin) : {}),
      ...(validation
        ? {
            validationStatus: validation.status,
            validationReason: validation.reason,
            ...(validation.analysis ? { validationAnalysis: validation.analysis } : {}),
          }
        : {}),
    },
  };
  return withFingerprint(finding, {
    discriminator: [
      component?.rule.id ?? '',
      ...(entry.decoded?.map((step) => step.encoding) ?? []),
      entry.decodedRuleId ?? '',
      entry.origin?.blob.slice(0, 12) ?? '',
    ].join(':'),
  });
}

/** A history finding says which commit carried the value, in one sentence. */
function describeCommit(entry: PairedMatch): string {
  const introduced = entry.origin?.introduced ?? null;
  if (introduced === null) return '';
  const date = introduced.date.slice(0, 10);
  const later = (entry.origin?.total ?? 0) - 1;
  const alsoSeen = later > 0 ? ` ${later} later commit${later === 1 ? '' : 's'} touched the same blob.` : '';
  return ` Committed as ${introduced.sha.slice(0, 12)} by ${introduced.author || 'an unnamed author'} on ${date}.${alsoSeen}`;
}

/**
 * What a decode adds to a finding's id.
 *
 * The value's fingerprint is part of it because two encoded credentials can sit
 * on one line: one base64 blob holding two keys would otherwise produce one id
 * twice, and anything keyed on the id — a baseline, a suppression, an editor's
 * overlay — would merge two credentials into one.
 */
function decodeSuffix(entry: PairedMatch): string[] {
  if (entry.decoded === undefined) return [];
  const credential = entry.component?.secret ?? entry.match.secret;
  const fingerprint = createHash('sha256').update(credential).digest('hex').slice(0, 8);
  return ['decoded', ...entry.decoded.map((step) => step.encoding), fingerprint];
}

function blobSuffix(entry: PairedMatch): string[] {
  if (entry.origin === undefined || entry.origin.blob === '') return [];
  return ['blob', entry.origin.blob.slice(0, 12)];
}

function historyMetadata(origin: HistoryOrigin) {
  return {
    ...(origin.blob !== '' ? { blob: origin.blob } : {}),
    paths: origin.paths,
    commit: origin.introduced,
    // Null when git could not answer, because a zero would read as "no commit
    // carried this value".
    commitsTouchingBlob: origin.known ? origin.total : null,
    ...(origin.commits.length > 1 ? { committingHistory: origin.commits.slice(0, 20) } : {}),
  };
}

export class SecretsScanner {
  readonly tool = 'arniko-secrets' as const;

  constructor(private readonly config: SecretsScannerConfig = {}) {}

  async run(target: ScanTarget): Promise<ScanResult> {
    const scanId = randomUUID();
    const startedAt = new Date();
    const start = Date.now();

    let pack: CompiledPack;
    try {
      pack = loadPack(this.config.packPath);
    } catch (error) {
      // A pack that cannot be read is a scan that checked nothing. Saying so is
      // the whole point: the alternative is a clean result over an unread tree.
      return {
        scanId,
        status: 'failed',
        tool: 'arniko-secrets',
        target,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - start,
        error: `the credential pack could not be loaded: ${(error as Error).message}`,
        failureKind: 'internal',
        metadata: { rulePacks: [] },
      };
    }

    if (this.config.excludeRules && this.config.excludeRules.length > 0) {
      const excluded = new Set(this.config.excludeRules);
      pack = { ...pack, rules: pack.rules.filter((rule) => !excluded.has(rule.id)) };
    }

    let baseline: { baseline: SecretBaseline; path: string } | null = null;
    if (this.config.baselinePath !== undefined) {
      try {
        const path = this.config.baselinePath;
        baseline = { baseline: parseSecretBaseline(readFileSync(path, 'utf8'), path), path };
      } catch (error) {
        return {
          scanId,
          status: 'failed',
          tool: 'arniko-secrets',
          target,
          findings: [],
          startedAt,
          completedAt: new Date(),
          durationMs: Date.now() - start,
          error: `the secrets baseline could not be loaded: ${(error as Error).message}`,
          failureKind: 'internal',
          metadata: { rulePacks: [packCitation(pack)] },
        };
      }
    }

    if (this.config.history !== undefined && this.config.history !== false) {
      return this.scanHistoryOf(target, pack, scanId, startedAt, start, baseline);
    }

    const root = resolve(target.identifier);
    // A remote is not a tree on this disk. Reporting it as an unreadable
    // directory would name a read failure for the wrong reason, so it is
    // refused with the mode that does read it.
    if (classifySource(target.identifier).kind === 'remote') {
      return {
        scanId,
        status: 'failed',
        tool: 'arniko-secrets',
        target,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - start,
        error: `a remote repository is read through its history; enable history for this scan to read ${scrubUrl(target.identifier)}`,
        failureKind: 'internal',
        metadata: { rulePacks: [{ id: pack.id, version: pack.version }] },
      };
    }
    // A target that is not a directory checks nothing, and `detectTree` would
    // walk it as an unreadable directory and report zero findings over it. A
    // file is a request this scanner can serve: it reads the one file.
    let stat;
    try {
      stat = statSync(root);
    } catch (error) {
      return {
        scanId,
        status: 'failed',
        tool: 'arniko-secrets',
        target,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - start,
        error: `the scan target could not be read: ${(error as Error).message}`,
        failureKind: 'internal',
        metadata: { rulePacks: [{ id: pack.id, version: pack.version }] },
      };
    }
    const detected = stat.isDirectory()
      ? detectTree(root, pack, {
          ...(this.config.maxFileBytes !== undefined ? { maxFileBytes: this.config.maxFileBytes } : {}),
          ...(this.config.exclude !== undefined ? { exclude: this.config.exclude } : {}),
          ...(this.config.decode !== undefined ? { decode: this.config.decode } : {}),
          ...(this.config.files !== undefined ? { files: this.config.files } : {}),
        })
      : detectFile(root, pack, this.config.maxFileBytes, { decode: this.config.decode !== false });

    const graded = await this.grade(detected.matches, pack);
    const applied = this.finishWithBaseline(graded.findings, baseline);

    return {
      scanId,
      status: 'completed',
      tool: 'arniko-secrets',
      target,
      findings: applied.findings,
      startedAt,
      completedAt: new Date(),
      durationMs: Date.now() - start,
      metadata: {
        rulePacks: [packCitation(pack)],
        filesScanned: detected.filesScanned,
        skippedFiles: detected.skipped.length,
        // A file the scan could not read is coverage it does not have. The list
        // travels with the result so a caller can say what was missed.
        skipped: detected.skipped.slice(0, 50),
        decode: pack.decode === undefined ? 'off' : this.config.decode === false ? 'off' : 'on',
        decodedFindings: graded.findings.filter((finding) => finding.metadata?.['decodeSteps'] !== undefined).length,
        validation: this.config.validation === true,
        validated: graded.validated,
        needsValidation: graded.needsValidation,
        ...applied.metadata,
      },
    };
  }

  /**
   * The target's history, including commits the working tree no longer holds.
   *
   * Every failure here is a failed result rather than an empty one. A history
   * that could not be walked and a history with no credential in it look the
   * same in a findings array, and that is the confusion this whole module is
   * built to prevent.
   */
  private async scanHistoryOf(
    target: ScanTarget,
    pack: CompiledPack,
    scanId: string,
    startedAt: Date,
    start: number,
    baseline: { baseline: SecretBaseline; path: string } | null
  ): Promise<ScanResult> {
    const limits = typeof this.config.history === 'object' ? this.config.history : {};
    const timeoutMs = limits.timeoutMs ?? this.config.timeoutMs;
    const source = classifySource(target.identifier);

    let materialised;
    try {
      materialised = materialiseSource(source, { ...(timeoutMs !== undefined ? { timeoutMs } : {}) });
    } catch (error) {
      return {
        scanId,
        status: 'failed',
        tool: 'arniko-secrets',
        target,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - start,
        error: (error as Error).message,
        failureKind: 'service_unavailable',
        metadata: { rulePacks: [packCitation(pack)], history: { remote: source.kind === 'remote' } },
      };
    }

    try {
      const addedLinesMode = limits.mode === 'added-lines';
      const scan = addedLinesMode
        ? scanAddedLines(materialised.path, pack, {
            ...(limits.maxCommits !== undefined ? { maxCommits: limits.maxCommits } : {}),
            ...(this.config.exclude !== undefined ? { exclude: this.config.exclude } : {}),
            ...(this.config.decode !== undefined ? { decode: this.config.decode } : {}),
            ...(timeoutMs !== undefined ? { timeoutMs } : {}),
          })
        : scanHistory(materialised.path, pack, {
            ...(limits.maxBlobs !== undefined ? { maxBlobs: limits.maxBlobs } : {}),
            ...(limits.maxBlobBytes !== undefined ? { maxBlobBytes: limits.maxBlobBytes } : {}),
            ...(this.config.exclude !== undefined ? { exclude: this.config.exclude } : {}),
            ...(this.config.decode !== undefined ? { decode: this.config.decode } : {}),
            ...(timeoutMs !== undefined ? { timeoutMs } : {}),
          });

      // A history scan is additive. The working tree holds what nobody committed
      // — an ignored `.env`, a file staged for the next commit — and that is
      // where a live credential usually sits. Reading only the history would
      // report such a target clean. A bare repository has no tree to read, and a
      // remote has no tree on this disk.
      // The tree pass has no guard of its own. A tree this process cannot walk is
      // a target it cannot report on, so the failure reaches the caller as a
      // failed scan rather than as a history result with a note attached.
      const tree =
        scan.bare || source.kind === 'remote'
          ? null
          : detectTree(materialised.path, pack, {
              ...(this.config.maxFileBytes !== undefined ? { maxFileBytes: this.config.maxFileBytes } : {}),
              ...(this.config.exclude !== undefined ? { exclude: this.config.exclude } : {}),
              ...(this.config.decode !== undefined ? { decode: this.config.decode } : {}),
              ...(this.config.files !== undefined ? { files: this.config.files } : {}),
            });
      const entries = withoutTreeDuplicates(tree?.matches ?? [], scan.matches);
      const graded = await this.grade(entries, pack);
      const applied = this.finishWithBaseline(graded.findings, baseline);

      return {
        scanId,
        status: 'completed',
        tool: 'arniko-secrets',
        target,
        findings: applied.findings,
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - start,
        metadata: {
          rulePacks: [packCitation(pack)],
          filesScanned: tree?.filesScanned ?? 0,
          ...coverageRows(tree, scan.skipped, materialised.path),
          decode: pack.decode === undefined ? 'off' : this.config.decode === false ? 'off' : 'on',
          decodedFindings: graded.findings.filter((finding) => finding.metadata?.['decodeSteps'] !== undefined).length,
          validation: this.config.validation === true,
          validated: graded.validated,
          needsValidation: graded.needsValidation,
          history: {
            mode: addedLinesMode ? 'added-lines' : 'blobs',
            commits: scan.commits,
            blobs: 'blobs' in scan ? scan.blobs : 0,
            ...(addedLinesMode ? { addedLines: (scan as ReturnType<typeof scanAddedLines>).addedLines } : {}),
            truncated: scan.truncated,
            shallow: scan.shallow,
            bare: scan.bare,
            remote: materialised.remote,
          },
          ...applied.metadata,
        },
      };
    } catch (error) {
      return {
        scanId,
        status: 'failed',
        tool: 'arniko-secrets',
        target,
        findings: [],
        startedAt,
        completedAt: new Date(),
        durationMs: Date.now() - start,
        error: `the history could not be read: ${(error as Error).message}`,
        failureKind: 'internal',
        metadata: { rulePacks: [packCitation(pack)], history: { remote: materialised.remote } },
      };
    } finally {
      materialised.cleanup();
    }
  }

  /**
   * Applies the baseline and optionally writes a fresh one.
   *
   * Writing happens before suppression so a refreshed baseline records every
   * finding this run found, and suppression only removes findings the old
   * baseline proves are the same credential. Stale entries are surfaced in
   * metadata rather than dropped.
   */
  private finishWithBaseline(
    findings: ScanFinding[],
    baseline: { baseline: SecretBaseline; path: string } | null
  ): { findings: ScanFinding[]; metadata: Record<string, unknown> } {
    const metadata: Record<string, unknown> = {};
    let remaining = findings;
    let outcome: SecretBaselineOutcome | null = null;

    if (this.config.baselineWritePath !== undefined) {
      const written = writeSecretBaseline(findings);
      writeFileSync(this.config.baselineWritePath, serializeSecretBaseline(written));
      metadata['baselineWritten'] = {
        path: this.config.baselineWritePath,
        entries: written.entries.length,
      };
    }

    if (baseline !== null) {
      outcome = applySecretBaseline(findings, baseline.baseline, baseline.path);
      remaining = outcome.findings;
      metadata['baseline'] = {
        path: baseline.path,
        suppressed: outcome.suppressed.length,
        new: outcome.findings.length,
        stale: outcome.stale.map((row) => ({
          source: row.source,
          fingerprint: row.entry.fingerprint,
          ruleId: row.entry.ruleId,
          file: row.entry.file,
          line: row.entry.line,
        })),
        refused: outcome.refused,
      };
    }
    return { findings: remaining, metadata };
  }

  /** Turns matches into findings, asking each provider when the caller asked. */
  private async grade(entries: PairedMatch[], pack?: CompiledPack): Promise<{
    findings: ScanFinding[];
    validated: number;
    needsValidation: number;
  }> {
    const budget = { remaining: this.config.validationBudget ?? DEFAULT_BUDGET };
    const findings: ScanFinding[] = [];
    for (const entry of entries) {
      let validation: ValidationOutcome | undefined;
      if (this.config.validation === true) {
        const key = entry.match.rule.validate;
        if (key !== undefined && hasProbe(key)) {
          validation = await validateSecret(
            key,
            {
              secret: entry.match.secret,
              components: componentSecrets(entry),
            },
            { budget, ...(this.config.timeoutMs !== undefined ? { timeoutMs: this.config.timeoutMs } : {}) }
          );
        } else if (key !== undefined) {
          // The pack names a probe this build does not have. Saying so is more
          // use than an empty field that reads as "not asked".
          validation = { status: 'error', reason: `the pack names a '${key}' probe and this build has none` };
        } else if (entry.match.rule.needsValidation !== undefined) {
          // The format cannot be asked from here. The finding carries the pack's
          // own reason so nobody reads "no verdict" as "no problem".
          validation = { status: 'needs_validation', reason: entry.match.rule.needsValidation };
        }
      }
      findings.push(toFinding(entry, validation, pack));
    }
    const ordered = sortFindings(findings);
    return {
      findings: ordered,
      validated: ordered.filter((finding) => finding.metadata?.['validationStatus'] === 'valid').length,
      needsValidation: ordered.filter((finding) => finding.metadata?.['validationStatus'] === 'needs_validation')
        .length,
    };
  }
}

/**
 * What neither pass read, said once per file.
 *
 * The two passes name paths differently: the tree walk reports the path it opened,
 * and the history walk reports the path the blob lived at. A file both passes
 * skipped would otherwise appear twice and inflate `skippedFiles` for one file.
 */
function coverageRows(
  tree: DetectResult | null,
  history: Array<{ file: string; reason: string }>,
  root: string
): { skippedFiles: number; skipped: Array<{ file: string; reason: string }> } {
  const rows = [...(tree?.skipped ?? []), ...history];
  const seen = new Set<string>();
  const unique = rows.filter((row) => {
    const key = row.file.startsWith(root) ? relative(root, row.file) : row.file;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return { skippedFiles: unique.length, skipped: unique.slice(0, 50) };
}

/** One credential in one file, whichever pass found it. */
function valueKey(entry: PairedMatch): string {
  return `${entry.match.rule.id}\u0000${entry.match.file}\u0000${entry.component?.secret ?? entry.match.secret}`;
}

/**
 * One finding per credential when the tree and the history both hold it.
 *
 * A value that is still committed appears in both passes. The tree row survives,
 * because that is where the credential can be deleted now, and the history row's
 * origin is copied onto it, because the commit is the other thing a reader needs:
 * which commits to purge. Without that copy `--history` would return exactly what
 * a plain scan returns for the most common case, which is a live committed key.
 *
 * The origin comes from the earliest blob that carried the value, ordered by
 * commit date and then by sha so the choice never depends on walk order. Its
 * `introduced` commit carried this value, whichever blob it wrote.
 *
 * A value the tree no longer holds keeps every blob the history found it in,
 * because those are separate events in separate commits.
 */
function withoutTreeDuplicates(tree: PairedMatch[], history: PairedMatch[]): PairedMatch[] {
  if (tree.length === 0) return history;
  const earliest = new Map<string, HistoryOrigin>();
  for (const entry of history) {
    const origin = entry.origin;
    if (origin === undefined) continue;
    const key = valueKey(entry);
    const existing = earliest.get(key);
    if (existing === undefined || originIsEarlier(origin, existing)) earliest.set(key, origin);
  }
  const merged = tree.map((entry) => {
    const origin = earliest.get(valueKey(entry));
    return origin === undefined || entry.origin !== undefined ? entry : { ...entry, origin };
  });
  const seen = new Set(tree.map(valueKey));
  return [...merged, ...history.filter((entry) => !seen.has(valueKey(entry)))];
}

/**
 * Whether one origin's introduction is older than another's, deterministically.
 *
 * An origin that names no commit loses to one that does, because a lookup that
 * failed is not evidence of an earlier commit. Equal epochs fall to the sha, so
 * the choice never depends on walk order.
 */
function originIsEarlier(candidate: HistoryOrigin, existing: HistoryOrigin): boolean {
  if (candidate.introduced === null) return false;
  if (existing.introduced === null) return true;
  if (candidate.introduced.epoch !== existing.introduced.epoch) {
    return candidate.introduced.epoch < existing.introduced.epoch;
  }
  return candidate.introduced.sha < existing.introduced.sha;
}

/** The pack a run applied, as a result cites it. */
function packCitation(pack: CompiledPack) {
  return {
    id: pack.id,
    version: pack.version,
    // A loaded TOML pack carries its own citation fields; the shipped pack is
    // Arniko's own, licensed by the package.
    source: pack.id,
    licence: pack.licence ?? 'Apache-2.0 OR MPL-2.0',
    redistributable: pack.redistributable ?? true,
    locator: pack.locator ?? SECRET_PACK_LOCATOR,
    rules: pack.rules.length,
    digest: pack.digest,
  };
}

/** Loads the pack a path names, choosing the compatible TOML loader for `.toml`. */
function loadPack(path: string | undefined): CompiledPack {
  if (path !== undefined && path.toLowerCase().endsWith('.toml')) return loadGitleaksPack(path);
  return loadSecretPack(path);
}

/** The partner credentials a composite match carried, keyed by rule id. */
function componentSecrets(entry: PairedMatch): Record<string, string> {
  const components: Record<string, string> = {};
  if (entry.component) components[entry.component.rule.id] = entry.component.secret;
  return components;
}
