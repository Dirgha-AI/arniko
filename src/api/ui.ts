/**
 * `/ui` — the dashboard, server-rendered.
 *
 * The v0.3.0 release notes record that the web interface was dropped because the
 * coverage census did not exist. This route is what replaces it, built on what
 * the API already answers rather than on a second model of a scan: the list is
 * `orchestrator.scanHistory`, the detail is `getScanDetails` and `getFindings`,
 * and the coverage sentence on both comes from `src/coverage/census.ts`, which
 * composes the same wording the CLI prints.
 *
 * Two rules shape every page here:
 *
 * 1. **A gap is as loud as a finding.** A scan whose analysis is not recorded, a
 *    scanner that failed, a finding with no state and a scan that analysed
 *    nothing each get their own visible line. None of them is a zero in a table.
 * 2. **Every finding carries the time of the evidence behind it** (ADR-0018).
 *    A stored scan describes one tree at one moment, and the page says which
 *    moment rather than presenting a five-day-old answer as the current one.
 * 3. **Each finding's evidence panel and the scan's "what was not checked"
 *    panel show only what the scan record carries.** Scanner version, the
 *    SARIF rule id (`sarifRuleId` in `src/contract/sarif.ts`), the
 *    CycloneDX purl, the VEX digest and the signed indicator are printed when
 *    recorded and named as not recorded when they are not — never filled in.
 *
 * The page is plain HTML with an inline stylesheet and no client JavaScript. A
 * reader in an air-gapped install gets the whole surface from the one process
 * that already serves the API.
 */

import { randomUUID, timingSafeEqual } from 'node:crypto';
import { Hono, type Context } from 'hono';
import { HistoryCursorError, type ArnikoOrchestrator, type Finding, type ScanStatus } from '../orchestrator.js';
import type { ScannerReport } from '../types/index.js';
import type { Authenticator } from '../auth/authenticator.js';
import type { AuditService } from '../audit/auditService.js';
import { credentialFromRequest } from '../auth/middleware.js';
import type { ApiEnv, Principal } from '../auth/types.js';
import { scanCensus, type ScanCensus } from '../coverage/census.js';
import { STATE_WORDS } from '../contract/present.js';
import { FINDING_STATES, type FindingState } from '../contract/types.js';
import { badge, empty, esc, page, table, type Tone } from './html.js';

export interface UiRouteDeps {
  orchestrator: ArnikoOrchestrator;
  authenticator: Authenticator;
  audit: AuditService;
}

/** Where the browser keeps the key it was given. One cookie, one purpose. */
const SESSION_COOKIE = 'arniko_ui_key';

/** How long a browser keeps the key it was given. */
const SESSION_SECONDS = 12 * 60 * 60;

/**
 * The token that ties a form post to this browser.
 *
 * A `SameSite=Strict` cookie alone stops a cross-site post from carrying the
 * session, but it does not stop a login CSRF: a form on another origin can sign
 * a person into an account that is not theirs, and every page they then read is
 * the attacker's tenant. So every state-changing route compares a token in the
 * form against one in a cookie this origin set. The cookie is `HttpOnly` because
 * the server does the comparing; no script needs to read it.
 */
const CSRF_COOKIE = 'arniko_ui_csrf';

const TONES: Record<FindingState | 'unstated', Tone> = {
  exploitable: 'bad',
  reachable: 'warn',
  present: 'info',
  unreachable: 'muted',
  not_applicable: 'muted',
  unknown: 'warn',
  unstated: 'warn',
};

/** `Unknown`, or the words for a state the record does not carry. */
function stateWord(state: FindingState | 'unstated'): string {
  return state === 'unstated' ? 'No state recorded' : STATE_WORDS[state];
}

function readCookie(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      const value = part.slice(separator + 1).trim();
      if (value.length === 0) return null;
      try {
        return decodeURIComponent(value);
      } catch {
        // A malformed escape is a cookie this server did not write. It identifies
        // nobody, which is the answer the caller gets either way.
        return null;
      }
    }
  }
  return null;
}

function sessionCookie(value: string, seconds: number, secure: boolean): string {
  const attributes = [`${SESSION_COOKIE}=${encodeURIComponent(value)}`, 'Path=/ui', 'HttpOnly', 'SameSite=Strict'];
  if (seconds > 0) attributes.push(`Max-Age=${seconds}`);
  else attributes.push('Max-Age=0');
  if (secure) attributes.push('Secure');
  return attributes.join('; ');
}

/** A cookie header value, ready to append. */
function cookieValue(name: string, value: string, seconds: number, secure: boolean): string {
  const attributes = [`${name}=${encodeURIComponent(value)}`, 'Path=/ui', 'HttpOnly', 'SameSite=Strict'];
  attributes.push(seconds > 0 ? `Max-Age=${seconds}` : 'Max-Age=0');
  if (secure) attributes.push('Secure');
  return attributes.join('; ');
}

/** Two tokens are the same token, in a time that does not depend on them. */
function tokensMatch(submitted: unknown, stored: string | null): boolean {
  if (typeof submitted !== 'string' || !stored) return false;
  const left = Buffer.from(submitted, 'utf8');
  const right = Buffer.from(stored, 'utf8');
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

function isSecure(c: Context): boolean {
  const forwarded = c.req.header('x-forwarded-proto');
  if (forwarded) return forwarded.split(',')[0]?.trim() === 'https';
  return new URL(c.req.url).protocol === 'https:';
}

/** When something happened, to the minute, in the reader's own rendering of UTC. */
function when(value: Date | string | null | undefined): string {
  if (!value) return '';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return date.toISOString().slice(0, 16).replace('T', ' ') + 'Z';
}

function duration(ms: number | null | undefined): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return '';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.round(ms / 60_000)} min`;
}

/** The state counts, as badges, with every state named whether or not it is zero. */
function stateCounts(census: ScanCensus): string {
  return `<div class="counts">${[...FINDING_STATES, 'unstated' as const]
    .map((state) => {
      const count = census.findings.byState[state];
      return badge(`${stateWord(state)} ${count}`, count > 0 ? TONES[state] : 'muted');
    })
    .join('')}</div>`;
}

/** The coverage line, marked when the record cannot say what was analysed. */
function coverageLine(census: ScanCensus): string {
  const tone = census.files.measured ? (census.verdict === 'analysed' ? '' : ' gap') : ' gap';
  return `<div class="line${tone}">${esc(census.line)}</div>`;
}

/**
 * A scan's status, with the word carrying it as well as the colour.
 *
 * `completed` is not a clean bill: a scan can complete with two of its four
 * scanners down, and a green tick beside that would be the false clean this
 * product exists to avoid. So the badge says which completion it was.
 */
function statusBadge(status: ScanStatus, census: ScanCensus): string {
  if (status === 'failed') return badge('Failed', 'bad');
  if (status === 'pending' || status === 'running') return badge(status === 'pending' ? 'Pending' : 'Running', 'info');
  if (census.verdict === 'nothing_analysed') return badge('Completed, nothing analysed', 'bad');
  if (census.verdict === 'not_measured') return badge('Completed, coverage not recorded', 'warn');
  if (census.verdict === 'partial') return badge('Completed, partial coverage', 'warn');
  return badge('Completed', 'ok');
}

/** The findings cell: a count of zero is a claim, so it says what it rests on. */
function findingsCell(census: ScanCensus): string {
  if (census.verdict === 'running') return badge('No verdict yet', 'info');
  if (census.findings.total > 0) return `<strong>${census.findings.total}</strong> ${stateCounts(census)}`;
  if (census.verdict === 'nothing_analysed') return badge('No finding, and nothing analysed', 'bad');
  if (!census.files.measured) return badge('No finding, coverage not recorded', 'warn');
  // A scan whose findings a policy rule removed found them. A green zero here
  // would report the rule as a quiet target.
  if (census.findings.suppressed > 0) {
    return badge(`No finding; ${census.findings.suppressed} excluded by policy`, 'warn');
  }
  if (census.verdict === 'partial') return badge('No finding in the analysed subset', 'info');
  return badge('No findings recorded', 'ok');
}

/**
 * What this page cannot tell a reader, in one place.
 *
 * Every entry is a count of something the page saw and could not answer for. The
 * page says so at the top because the alternative — a table of numbers that adds
 * up to a clean-looking screen — is the failure this whole build exists to stop.
 */
function gapsNotice(census: readonly ScanCensus[]): string | null {
  const unrecorded = census.filter((entry) => !entry.files.measured);
  const nothing = census.filter((entry) => entry.verdict === 'nothing_analysed');
  const incomplete = census.filter((entry) => entry.scanners.skipped + entry.scanners.failed > 0);
  const unknown = census.reduce((total, entry) => total + entry.findings.byState.unknown, 0);
  const unstated = census.reduce((total, entry) => total + entry.findings.byState.unstated, 0);
  const items: string[] = [];
  if (nothing.length > 0) items.push(`<li>${nothing.length} scan(s) where no scanner completed, so nothing in them is an answer about the target.</li>`);
  if (unrecorded.length > 0) items.push(`<li>${unrecorded.length} scan(s) whose file census is not recorded, so this page cannot say how much of the target was read.</li>`);
  if (incomplete.length > 0) items.push(`<li>${incomplete.length} scan(s) with a scanner that did not run to completion.</li>`);
  if (unknown > 0) items.push(`<li>${unknown} finding(s) whose reachability is unknown.</li>`);
  if (unstated > 0) items.push(`<li>${unstated} finding(s) whose record carries no state at all.</li>`);
  if (items.length === 0) return null;
  return `<strong>What this page cannot tell you</strong><ul>${items.join('')}</ul>`;
}

/** A non-empty string (or a finite number rendered as one) from an unknown value. */
function textValue(value: unknown): string | null {
  if (typeof value === 'string' && value.trim().length > 0) return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return null;
}

function recordOf(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/** The first recorded text among `sources` under any of `keys`, or null. */
function firstText(
  sources: ReadonlyArray<Record<string, unknown> | null | undefined>,
  keys: readonly string[]
): string | null {
  for (const source of sources) {
    if (!source) continue;
    for (const key of keys) {
      const text = textValue(source[key]);
      if (text !== null) return text;
    }
  }
  return null;
}

function firstBool(
  sources: ReadonlyArray<Record<string, unknown> | null | undefined>,
  keys: readonly string[]
): boolean | null {
  for (const source of sources) {
    if (!source) continue;
    for (const key of keys) {
      if (typeof source[key] === 'boolean') return source[key];
    }
  }
  return null;
}

/**
 * What a scanner version looks like: `9.9.9`, `v1.2`, `1.2.3-rc.1`. Only
 * explicit keys (`scannerVersion`/`toolVersion`, plus a scanner report's own
 * typed `version` field) are read as a scanner version, and only values in
 * this shape render as one — a generic `version` key in metadata names the
 * package, the image and a dozen other things that are not this scanner.
 */
const SCANNER_VERSION_PATTERN = /^v?\d+(?:\.\d+){0,4}(?:[-+][0-9A-Za-z][0-9A-Za-z.+_-]*)?$/;

function scannerVersionValue(value: unknown): string | null {
  const text = textValue(value);
  if (text === null) return null;
  const trimmed = text.trim();
  return trimmed.length <= 64 && SCANNER_VERSION_PATTERN.test(trimmed) ? trimmed : null;
}

function firstScannerVersion(
  sources: ReadonlyArray<Record<string, unknown> | null | undefined>,
  keys: readonly string[]
): string | null {
  for (const source of sources) {
    if (!source) continue;
    for (const key of keys) {
      const version = scannerVersionValue(source[key]);
      if (version !== null) return version;
    }
  }
  return null;
}

/**
 * How a finding's signature stands in the record.
 *
 * `recorded-signed` / `recorded-unsigned`: a boolean was stored. It is badged
 * as recorded, not as verified — a stored claim is not its own proof, and a
 * page that called it proven would be upgrading it for free.
 * `recorded-signed-verified`: both stored booleans are present — `signed`
 * explicitly true AND a verification boolean explicitly true. Either one
 * alone never earns this badge.
 * `recorded-verification`: a verification boolean was stored but no signed
 * boolean was. It is badged as verification recorded with the signature not
 * recorded, never as signed.
 * `signature-recorded`: signature text was stored but no boolean. Anything
 * else is `not-recorded`, which is the honest answer for almost every scan
 * this record shape carries today.
 */
type SignedState =
  | 'recorded-signed'
  | 'recorded-signed-verified'
  | 'recorded-verification'
  | 'recorded-verification-unsigned'
  | 'recorded-unsigned'
  | 'signature-recorded'
  | 'not-recorded';

/** Everything the per-finding evidence panel shows, as recorded — or null per field. */
interface FindingEvidence {
  scanner: string | null;
  scannerVersion: string | null;
  sarifRuleId: string | null;
  purl: string | null;
  vexDigest: string | null;
  signed: SignedState;
}

/**
 * The evidence behind one finding, read from what the scan stored.
 *
 * Every field is looked up where the producers that write it actually put it,
 * and only there: a dependency finding carries its purl in
 * `metadata.purl` (`src/dependencies/findings.ts`), a scanner report may carry
 * a version beside its tool name under an explicit version key, and the SARIF
 * rule id follows `src/contract/sarif.ts`: CWE first, then the scanner's rule
 * — the contract's synthetic `${scanner}-${id}` fallback is not a recorded
 * value, so the panel reads null there instead of inventing one.
 * A field nothing recorded reads null here and "Not recorded" on the page;
 * the panel never derives a version from a package version, a purl from a
 * package name, or a signature from a digest.
 */
function findingEvidence(finding: Finding, report: ScannerReport | undefined): FindingEvidence {
  const findingRecord = finding as unknown as Record<string, unknown>;
  const metadata = recordOf(finding.metadata);
  const reportRecord = (report ? (report as unknown as Record<string, unknown>) : null);
  const reportMetadata = reportRecord ? recordOf(reportRecord['metadata']) : null;
  const reportAccounting = report ? recordOf(report.accounting) : null;
  const vexRecord =
    recordOf(metadata?.['vex']) ?? recordOf(metadata?.['vexAttestation']) ?? recordOf(findingRecord['vex']);
  // The run-level VEX/signed evidence the orchestrator recorded on the
  // scanner report (`ScannerReport.vexDigest`/`signed`/`signatureVerified`,
  // or a `vex` record beside them). Per-finding values above win; these are
  // the fallback for what the run recorded but the finding did not repeat.
  const reportVexRecord = reportRecord
    ? (recordOf(reportRecord['vex']) ?? recordOf(reportMetadata?.['vex']))
    : null;
  const packageRecord = recordOf(metadata?.['package']) ?? recordOf(findingRecord['package']);
  const componentRecord = recordOf(metadata?.['component']) ?? recordOf(findingRecord['component']);

  // The report's own typed `version` field is a scanner version; a generic
  // `version` key anywhere else (metadata, accounting, the finding) is not.
  const scannerVersion =
    firstScannerVersion([reportRecord], ['scannerVersion', 'toolVersion', 'version']) ??
    firstScannerVersion([reportMetadata, reportAccounting], ['scannerVersion', 'toolVersion']) ??
    firstScannerVersion([findingRecord, metadata], ['scannerVersion', 'toolVersion']);

  // Aligned with `sarifRuleId` in `src/contract/sarif.ts`: CWE first, then
  // the scanner's own rule id.
  const sarifRuleId =
    textValue(finding.cwe) ?? firstText([findingRecord, metadata], ['ruleId', 'rule']);

  const purl =
    firstText([findingRecord, metadata], ['purl', 'packagePurl', 'productPurl']) ??
    firstText([packageRecord, componentRecord], ['purl']);

  const vexDigest =
    firstText([findingRecord, metadata, vexRecord], [
      'vexDigest',
      'vex_digest',
      'attestationBlake3',
      'attestation_blake3',
      'blake3Digest',
      'blake3',
    ]) ??
    // A bare `digest` counts only inside the VEX sub-record: at finding level
    // that word names image and package digests, which are not VEX digests.
    firstText([vexRecord], ['digest']) ??
    firstText([reportRecord, reportVexRecord], [
      'vexDigest',
      'vex_digest',
      'attestationBlake3',
      'attestation_blake3',
      'blake3Digest',
      'blake3',
    ]) ??
    firstText([reportVexRecord], ['digest']);

  const signedFlag = firstBool(
    [metadata, vexRecord, findingRecord, reportRecord, reportVexRecord],
    ['signed', 'vexSigned', 'isSigned']
  );
  const signatureText = firstText([metadata, vexRecord, findingRecord, reportRecord, reportVexRecord], [
    'signature',
    'vexSignature',
    'ed25519_sig_hex',
    'ed25519SigHex',
  ]);
  const signatureTextPresent = firstBool(
    [metadata, vexRecord, findingRecord, reportRecord, reportVexRecord],
    ['signatureTextPresent']
  );
  // Verification is its own recorded boolean, never inferred from a stored
  // signature. The explicit verification keys stand on their own as recorded
  // verification; a generic `verified` counts only inside a VEX record (where
  // it names the signature check) and only when `signed` was also explicitly
  // recorded true — alone it is not signature verification.
  const verifiedFlag =
    firstBool([metadata, vexRecord, findingRecord, reportRecord, reportVexRecord], [
      'signatureVerified',
      'vexVerified',
    ]) ?? (signedFlag === true ? firstBool([vexRecord, reportVexRecord], ['verified']) : null);
  // "Signed (verified)" needs both booleans, explicitly recorded. A lone
  // verification boolean is verification recorded with no signed boolean,
  // and signature text is a signature recorded — neither is signed.
  const signed: SignedState =
    signedFlag === true && verifiedFlag === true
      ? 'recorded-signed-verified'
      : verifiedFlag === true && signedFlag === false
        ? 'recorded-verification-unsigned'
        : verifiedFlag === true
          ? 'recorded-verification'
          : signedFlag === true
            ? 'recorded-signed'
            : signedFlag === false
              ? 'recorded-unsigned'
              : signatureText !== null || signatureTextPresent === true
                ? 'signature-recorded'
                : 'not-recorded';

  return {
    scanner: textValue(finding.tool) ?? textValue(report?.tool),
    scannerVersion,
    sarifRuleId,
    purl,
    vexDigest,
    signed,
  };
}

/** The scanner version a report carries, in the same places `findingEvidence` reads. */
function scannerVersionOf(report: ScannerReport): string | null {
  const reportRecord = report as unknown as Record<string, unknown>;
  return (
    firstScannerVersion([reportRecord], ['scannerVersion', 'toolVersion', 'version']) ??
    firstScannerVersion(
      [recordOf(reportRecord['metadata']), recordOf(report.accounting)],
      ['scannerVersion', 'toolVersion']
    )
  );
}

/** One evidence-panel row: the recorded value in code, or the reason there is none. */
function evidenceRow(label: string, value: string | null, absent: string): string {
  return `<dt>${esc(label)}</dt><dd>${
    value !== null ? `<code>${esc(value)}</code>` : `<span class="muted">${esc(absent)}</span>`
  }</dd>`;
}

/** The per-finding evidence panel: six named fields, recorded or not recorded. */
function evidenceRows(finding: Finding, report: ScannerReport | undefined): string {
  const evidence = findingEvidence(finding, report);
  const signedCell =
    evidence.signed === 'recorded-signed-verified'
      ? badge('Signed (verified)', 'ok')
      : evidence.signed === 'recorded-verification'
        ? badge('Verification recorded (signature not recorded)', 'info')
        : evidence.signed === 'recorded-verification-unsigned'
          ? badge('Verification recorded (not signed)', 'info')
          : evidence.signed === 'recorded-signed'
            ? badge('Signed (recorded)', 'ok')
            : evidence.signed === 'signature-recorded'
              ? badge('Signature recorded', 'info')
              : evidence.signed === 'recorded-unsigned'
                ? badge('Not signed (recorded)', 'muted')
                : badge('Signed: not recorded', 'muted');
  return [
    evidenceRow('Scanner', evidence.scanner, 'Not recorded.'),
    evidenceRow(
      'Scanner version',
      evidence.scannerVersion,
      'Not recorded for this scanner in this scan record.'
    ),
    evidenceRow(
      'SARIF rule id',
      evidence.sarifRuleId,
      'Not recorded — this finding carries no CWE and no rule id, so no SARIF rule id can be shown.'
    ),
    evidenceRow('CycloneDX purl', evidence.purl, 'Not recorded — no package URL (purl) was stored for this finding.'),
    evidenceRow('VEX digest', evidence.vexDigest, 'Not recorded — no VEX digest was stored for this finding.'),
    `<dt>Signed</dt><dd>${signedCell}</dd>`,
  ].join('');
}

/**
 * Whether a skip reason says the tool itself was missing, in the adapter's
 * own words. Only genuine missing/not-installed phrasing counts: "is not
 * available" also describes a disabled scanner, an unreachable service or an
 * unsupported target, none of which says the binary is missing.
 */
function missingLike(reason: string | undefined): boolean {
  return reason !== undefined && /not found|not installed|binary[ _-]?missing/i.test(reason);
}

/**
 * The "what was not checked" panel (A4).
 *
 * The census line above says how much was covered; this panel is the other
 * half, named scanner by scanner. A completed scanner is the only row that
 * can say it ran. A skipped scanner with a missing-binary reason is missing;
 * a skipped scanner for any other reason (disabled, unsupported target, no
 * network) did not run, and calling it missing would invent a cause the
 * record does not carry. A failed scanner started and did not complete, so
 * its area was not checked to completion. The closing paragraph is load-bearing:
 * a scanner this scan never requested is absent from the panel, and the record
 * cannot say whether it was installed or missing — so no row, and no total,
 * is a claim about the whole target.
 */
function notCheckedPanel(
  census: ScanCensus,
  scanners: readonly ScannerReport[],
  requestedScanners?: readonly string[]
): string {
  const closing = `<p><strong>What this panel cannot say.</strong> A scanner this scan did not request is not listed here, and this record cannot say whether it was installed, missing, or never asked for. Even the completed rows above speak only for the requested scanners and the files the walk saw — not for the whole target.</p>`;

  const bullets: string[] = [];
  if (!census.files.measured) {
    bullets.push(
      `<li>Files: the file census is not recorded (${esc(census.files.reason ?? 'no reason recorded')}), so this page cannot say which files the code analysis read or skipped.</li>`
    );
  } else if (census.files.indexed < census.files.seen) {
    bullets.push(
      `<li>Files: the code analysis did not read ${census.files.seen - census.files.indexed} of ${census.files.seen} source files (see "The files it read"), so those files were not checked by the analysis.</li>`
    );
  } else {
    bullets.push(
      `<li>Files: the code analysis read every source file the walk saw (${census.files.indexed} of ${census.files.seen}). That covers only the files the walk saw.</li>`
    );
  }
  if (census.files.coverage && census.files.coverage.graph.status !== 'ready') {
    bullets.push(
      `<li>Code analysis: the graph itself reported status ${esc(census.files.coverage.graph.status)}${census.files.coverage.graph.reason ? ` (${esc(census.files.coverage.graph.reason)})` : ''}, so reachability answers rest on a graph that did not finish ready.</li>`
    );
  }
  if (census.findings.byState.unknown > 0) {
    bullets.push(
      `<li>${census.findings.byState.unknown} finding(s) are at state "unknown": their reachability was not established, so they were not checked to a verdict.</li>`
    );
  }
  if (census.findings.byState.unstated > 0) {
    bullets.push(
      `<li>${census.findings.byState.unstated} finding(s) carry no state at all in this record: nothing answered for them.</li>`
    );
  }
  if (census.findings.suppressed > 0) {
    bullets.push(
      `<li>${census.findings.suppressed} finding(s) were excluded by a policy rule, not found absent. They are in the record under "Policy" below.</li>`
    );
  }

  // A scanner the request named but no report records is a row here, not an
  // invisible gap in the denominator.
  const reportedTools = new Set(scanners.map((scanner) => scanner.tool));
  const absentRequested = [
    ...new Set((requestedScanners ?? []).filter((tool) => typeof tool === 'string' && tool.length > 0)),
  ].filter((tool) => !reportedTools.has(tool));

  if (scanners.length === 0 && absentRequested.length === 0) {
    return `<h2>What was not checked</h2><div class="line fail">No scanner reports are recorded for this scan, so this page cannot say which scanners were installed, which were missing, or what was checked. Treat the whole target as not checked by any scanner named here.</div><ul>${bullets.join('')}</ul>${closing}`;
  }

  const scannerRows = scanners.map((scanner) => {
    const version = scannerVersionOf(scanner);
    const name = `<code>${esc(scanner.tool)}</code>${version !== null ? `<br><span class="muted">version <code>${esc(version)}</code></span>` : ''}`;
    if (scanner.status === 'completed') {
      const gap =
        scanner.reason ??
        (scanner.accounting
          ? `accounting recorded: ${JSON.stringify(scanner.accounting)}`
          : null);
      return [
        name,
        badge('Ran to completion', 'ok'),
        gap !== null && gap !== ''
          ? esc(gap)
          : '<span class="muted">No gap recorded for this scanner in this scan.</span>',
      ];
    }
    if (scanner.status === 'skipped') {
      const reason = scanner.reason ?? 'no reason recorded';
      const verdict = missingLike(scanner.reason)
        ? badge('Missing — not installed', 'warn')
        : badge('Did not run', 'warn');
      return [
        name,
        verdict,
        `Was not checked by this scan: this scanner did not run (${esc(reason)}).`,
      ];
    }
    const detail = scanner.failureKind ?? scanner.reason ?? 'no reason recorded';
    return [
      name,
      badge('Failed — did not complete', 'bad'),
      `Was not checked to completion: ${esc(detail)}.${scanner.findings > 0 ? ` It reported ${scanner.findings} finding(s) before stopping, and the rest of its check did not finish.` : ' It produced no completed check.'}`,
    ];
  });

  const absentRows = absentRequested.map((tool) => [
    `<code>${esc(tool)}</code>`,
    badge('No report recorded', 'warn'),
    'Was requested for this scan but no scanner report is recorded for it, so it checked nothing to completion in this record.',
  ]);
  const rows = [...scannerRows, ...absentRows];

  return `<h2>What was not checked</h2><p>${census.scanners.completed} of ${census.scanners.requested} requested scanner(s) ran to completion; ${census.scanners.skipped} skipped; ${census.scanners.failed} failed. A skipped or failed scanner checked nothing to completion, whatever the scan total says.</p>${table(['Scanner', 'Installed / ran', 'What was not checked'], rows)}<ul>${bullets.join('')}</ul>${closing}`;
}

export function createUiRoutes(deps: UiRouteDeps): Hono<ApiEnv> {
  const app = new Hono<ApiEnv>();

  /**
   * The principal for this request, from the header or the browser's cookie.
   *
   * `presented` separates "nobody has signed in" from "the key this browser holds
   * identifies nobody". The first is a login form; the second is a login form with
   * the reason, because a key that was refused has to be replaced, not retyped.
   */
  async function principalFor(c: Context): Promise<{ principal: Principal | null; presented: boolean }> {
    const token = credentialFromRequest(c) ?? readCookie(c.req.header('cookie'), SESSION_COOKIE);
    if (!token) return { principal: null, presented: false };
    return { principal: await deps.authenticator.principalForToken(token), presented: true };
  }

  /**
   * The login page, with the token this browser will have to send back.
   *
   * A refused session cookie is cleared in the same response, so a reader who
   * arrives with a dead key gets one page and one fresh token rather than a form
   * they cannot submit.
   */
  function login(c: Context, presented: boolean, status: 200 | 401 = 200, message?: string): Response {
    const secure = isSecure(c);
    if (presented) c.header('set-cookie', sessionCookie('', 0, secure), { append: true });
    const token = readCookie(c.req.header('cookie'), CSRF_COOKIE) ?? randomUUID();
    c.header('set-cookie', cookieValue(CSRF_COOKIE, token, SESSION_SECONDS, secure), { append: true });
    return c.html(
      loginPage({
        csrf: token,
        error:
          message ??
          (presented ? 'The key this browser was holding did not identify anyone. Sign in again.' : null),
      }),
      status
    );
  }

  /** The sign-out control, which carries the token like every other form here. */
  function signOutForm(csrf: string): string {
    return `<form method="post" action="/ui/logout" style="display:inline"><input type="hidden" name="csrf" value="${esc(csrf)}"><button class="quiet" type="submit">Sign out</button></form>`;
  }

  /** The token for a page a signed-in reader is on, minted if the browser has none. */
  function pageToken(c: Context): string {
    const existing = readCookie(c.req.header('cookie'), CSRF_COOKIE);
    if (existing) return existing;
    const token = randomUUID();
    c.header('set-cookie', cookieValue(CSRF_COOKIE, token, SESSION_SECONDS, isSecure(c)), { append: true });
    return token;
  }

  function loginPage(options: { error?: string | null; csrf: string }): string {
    // A development server accepts a documented token without configuration,
    // and the only place that token is announced is the server log. Without
    // this line the first screen asks for a key and never says which key it
    // would accept. It is never shown in any other auth mode. The token
    // itself is not printed here: it can be set by ARNIKO_DEV_API_KEY, and a
    // credential is never served to an unauthenticated page.
    const developmentMode = deps.authenticator.status.mode === 'development-key';
    return page({
      title: 'Sign in — Arniko',
      heading: 'Sign in to the Arniko dashboard',
      subtitle: 'The dashboard reads the scans your API key can read. Paste the key once and this browser keeps it in a cookie for twelve hours.',
      body: `${
        developmentMode
          ? '<p class="hint"><strong>Development mode.</strong> No API key is configured, so this server accepts the development token printed in its startup log. Do not expose this server.</p>'
          : ''
      }<form class="login" method="post" action="/ui/session">
<input type="hidden" name="csrf" value="${esc(options.csrf)}">
<label for="token">API key</label>
<input id="token" name="token" type="password" autocomplete="current-password" required autofocus>
${options.error ? `<p class="error">${esc(options.error)}</p>` : ''}
<p><button type="submit">Sign in</button></p>
</form>`,
      footer:
        'Nothing is sent anywhere else. The key is checked against this process\'s own authenticator and kept in an HttpOnly cookie scoped to <code>/ui</code>.',
    });
  }

  app.get('/ui', async (c) => {
    const { principal, presented } = await principalFor(c);
    if (!principal) return login(c, presented);

    const rawLimit = c.req.query('limit');
    const limit = rawLimit === undefined ? 20 : Number(rawLimit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      return c.html(page({
        title: 'Bad request — Arniko',
        heading: 'The limit is not a number this page accepts',
        subtitle: '`limit` must be an integer from 1 to 100.',
        body: '<p><a href="/ui">Back to the scan list</a></p>',
      }), 400);
    }

    let pageOfScans: Awaited<ReturnType<typeof deps.orchestrator.scanHistory>>;
    try {
      pageOfScans = await deps.orchestrator.scanHistory(principal.organisationId, {
        limit,
        ...(c.req.query('cursor') ? { cursor: c.req.query('cursor')! } : {}),
      });
    } catch (error) {
      if (error instanceof HistoryCursorError) {
        return c.html(page({
          title: 'Bad request — Arniko',
          heading: 'That page cursor is not one this server issued',
          subtitle: 'A cursor from another server or a mistyped link cannot be followed, because answering page one would lose your place.',
          body: '<p><a href="/ui">Back to the first page</a></p>',
        }), 400);
      }
      throw error;
    }

    await deps.audit.record({
      principal,
      action: 'scan.list',
      resourceType: 'organisation',
      resourceId: principal.organisationId,
      outcome: 'success',
      details: { surface: 'ui', scans: pageOfScans.rows.length },
      sourceIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
      userAgent: c.req.header('user-agent') ?? null,
    });

    const rows = pageOfScans.rows.map((row) => [
      `<a href="/ui/scans/${esc(row.scanId)}"><code>${esc(row.targetId)}</code></a><br><span class="muted">${esc(row.targetType)}</span>`,
      `<span class="mono">${esc(when(row.startedAt ?? row.createdAt))}</span>`,
      statusBadge(row.status, row.census),
      coverageLine(row.census),
      findingsCell(row.census),
    ]);

    const censuses = pageOfScans.rows.map((row) => row.census);
    const body = pageOfScans.rows.length === 0
      ? empty('This organisation has no scans yet. A scan started with POST /api/arniko/scans appears here when it is accepted.')
      : `${table(['Target', 'Started', 'Status', 'Coverage', 'Findings by state'], rows)}
<p class="pager">${pageOfScans.nextCursor ? `<a href="/ui?limit=${limit}&amp;cursor=${esc(pageOfScans.nextCursor)}">Older scans →</a>` : '<span class="muted">No older scans on this page.</span>'}</p>`;

    return c.html(page({
      title: 'Scans — Arniko',
      heading: 'Scans',
      subtitle: `${principal.organisationSlug}: ${pageOfScans.rows.length} scan(s) on this page, newest first.`,
      breadcrumbs: `<span class="muted">${esc(principal.userEmail)}</span> &middot; ${signOutForm(pageToken(c))}`,
      notice: gapsNotice(censuses),
      body,
      footer:
        'Each row is one scan of one target at one moment. A scan that found nothing and a scan that analysed nothing read differently here on purpose: the second is not evidence about the target.',
    }));
  });

  app.get('/ui/scans/:id', async (c) => {
    const { principal, presented } = await principalFor(c);
    if (!principal) return login(c, presented);
    const scanId = c.req.param('id');

    const tenant = await deps.orchestrator.getScanTenant(scanId);
    if (!tenant || tenant.organisationId !== principal.organisationId) {
      return c.html(page({
        title: 'Not found — Arniko',
        heading: 'No scan with that id',
        subtitle: 'A scan in another organisation answers exactly as an unknown one does.',
        body: '<p><a href="/ui">Back to the scan list</a></p>',
      }), 404);
    }

    const details = await deps.orchestrator.getScanDetails(scanId);
    const stated = await deps.orchestrator.getFindings(scanId);
    if (!details || !stated) {
      return c.html(page({
        title: 'Not found — Arniko',
        heading: 'No scan with that id',
        body: '<p><a href="/ui">Back to the scan list</a></p>',
      }), 404);
    }

    await deps.audit.record({
      principal,
      action: 'findings.read',
      resourceType: 'scan',
      resourceId: scanId,
      outcome: 'success',
      projectId: tenant.projectId,
      details: { surface: 'ui', findings: stated.findings.length },
      sourceIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
      userAgent: c.req.header('user-agent') ?? null,
    });

    const census = scanCensus({
      scanId,
      status: details.status,
      targetType: details.targetType ?? null,
      targetId: details.targetId ?? null,
      requestedScanners: details.requestedScanners,
      scanners: stated.scanners,
      findings: stated.findings,
      analysis: details.analysis ?? null,
      policy: details.policy ?? null,
    });

    const notices: string[] = [];
    if (census.verdict === 'nothing_analysed') {
      notices.push(badge('Nothing analysed', 'bad') + ' No scanner completed for this target, so the finding list below is not an answer about it.');
    }
    if (!census.files.measured) {
      notices.push(badge('File census not recorded', 'warn') + ` ${esc(census.files.reason ?? '')}`);
    }
    if (census.findings.byState.unstated > 0) {
      notices.push(badge(`${census.findings.byState.unstated} with no state`, 'warn') + ' The scan record carries no verdict for these findings. They are not `present`; nothing answered for them.');
    }
    if (details.error) {
      notices.push(`${badge('The scan reported', 'bad')} <span class="error">${esc(details.error)}</span>`);
    }

    const fileSection = census.files.coverage
      ? `${table(
          ['Reason', 'Files', 'Count'],
          census.files.coverage.notAnalysed.length === 0
            ? [['&mdash;', '<span class="muted">every source file the walk saw was analysed</span>', String(census.files.indexed)]]
            : census.files.coverage.notAnalysed.map((group) => [
                esc(group.reason.replace(/_/g, ' ')),
                group.files.length === 0 ? '<span class="muted">&mdash;</span>' : group.files.slice(0, 20).map((file) => `<code>${esc(file)}</code>`).join('<br>') + (group.files.length > 20 ? `<br><span class="muted">and ${group.files.length - 20} more</span>` : ''),
                String(group.count),
              ]),
          `${census.files.indexed} of ${census.files.seen} source files analysed; the analysis reported status ${census.files.coverage.graph.status}${census.files.coverage.graph.reason ? ` (${census.files.coverage.graph.reason})` : ''}.`
        )}`
      : `<div class="line gap">${esc(census.files.reason ?? 'The file census is not recorded for this scan.')}</div>`;

    const scannersByTool = new Map(stated.scanners.map((scanner) => [scanner.tool, scanner]));

    const scannerRows = stated.scanners.map((scanner) => [
      `<code>${esc(scanner.tool)}</code>`,
      (() => {
        const version = scannerVersionOf(scanner);
        return version !== null
          ? `<code>${esc(version)}</code>`
          : '<span class="muted">Not recorded</span>';
      })(),
      scanner.status === 'completed'
        ? badge('Completed', 'ok')
        : scanner.status === 'skipped'
          ? badge('Skipped', 'warn')
          : badge('Failed', 'bad'),
      esc(duration(scanner.durationMs)),
      String(scanner.findings),
      [scanner.reason, scanner.failureKind ? `failure: ${scanner.failureKind}` : null, scanner.accounting ? `<code>${esc(JSON.stringify(scanner.accounting))}</code>` : null]
        .filter(Boolean)
        .map((part) => esc(part as string))
        .join('<br>'),
    ]);

    const findingBlocks = stated.findings.map((finding) => {
      const state = (finding.state ?? 'unstated') as FindingState | 'unstated';
      const located = typeof finding.file === 'string' && finding.file.length > 0;
      const where = located ? `${finding.file}${typeof finding.line === 'number' ? `:${finding.line}` : ''}` : 'no location';
      const evidence = [
        evidenceRows(finding, scannersByTool.get(finding.tool)),
        `<dt>State</dt><dd>${badge(stateWord(state), TONES[state])}${
          finding.stateEvidence?.status ? ` <span class="muted">from the analysis answer <code>${esc(finding.stateEvidence.status)}</code></span>` : ''
        }</dd>`,
        `<dt>Proof or evidence for that state</dt><dd>${
          finding.stateEvidence?.evidence
            ? esc(finding.stateEvidence.evidence)
            : '<span class="muted">No analysis answer was recorded for this place, so the state rests on the scanner\'s report alone.</span>'
        }</dd>`,
        `<dt>Scanner evidence</dt><dd>${
          finding.evidence ? `<pre class="mono">${esc(finding.evidence)}</pre>` : '<span class="muted">The scanner captured no output for this finding.</span>'
        }</dd>`,
        finding.ruleId || finding.rule
          ? `<dt>Rule</dt><dd><code>${esc(finding.ruleId ?? finding.rule)}</code>${
              finding.ruleSources && finding.ruleSources.length > 0
                ? `<br><span class="muted">${finding.ruleSources.map((source) => `${esc(source.id)} &mdash; ${esc(source.licence)}`).join('; ')}</span>`
                : ''
            }</dd>`
          : '',
        finding.description ? `<dt>Description</dt><dd>${esc(finding.description)}</dd>` : '',
        finding.remediation ? `<dt>Remediation</dt><dd>${esc(finding.remediation)}</dd>` : '',
        finding.cwe || finding.owasp ? `<dt>Class</dt><dd>${esc([finding.cwe, finding.owasp].filter(Boolean).join(' · '))}</dd>` : '',
      ].join('');
      return `<details><summary>${badge(stateWord(state), TONES[state])} ${badge(finding.severity, severityTone(finding.severity))} ${esc(finding.title)} &mdash; <code>${esc(where)}</code> <span class="muted">(${esc(finding.tool)})</span></summary><dl class="evidence">${evidence}</dl></details>`;
    });

    const policySection = details.policy && details.policy.length > 0
      ? `<h2>Policy</h2><p class="muted">A suppressed finding is not in the list above; this is the record that it was filtered rather than absent.</p>${table(
          ['Rule', 'Action', 'Matched'],
          details.policy.map((rule) => [`<code>${esc(rule.ruleId)}</code>`, esc(rule.action), String(rule.matched)])
        )}`
      : '';

    const body = `
<h2>Coverage</h2>
${coverageLine(census)}
${notCheckedPanel(census, stated.scanners, details.requestedScanners)}
<h2>The files it read</h2>
${fileSection}
<h2>Scanners</h2>
${stated.scanners.length === 0 ? empty('This scan has no scanner reports. A record with none cannot say whether anything ran.') : table(['Scanner', 'Version', 'Status', 'Duration', 'Findings', 'Reason and accounting'], scannerRows)}
<h2>Findings</h2>
${stated.findings.length === 0
  ? census.verdict === 'nothing_analysed'
    ? '<div class="line fail">No finding is listed, and that is not a clean result: no scanner completed for this target.</div>'
    : '<p>No finding was recorded. Read it with the coverage line above: it is a statement about the analysed subset, not about the target.</p>'
  : `<p class="muted">${census.findings.total} finding(s).${
      census.findings.unlocated > 0
        ? ` ${census.findings.unlocated} carry no file and line, so no code path is claimed about them.`
        : ''
    }</p>${stateCounts(census)}${findingBlocks.join('')}`}
${policySection}`;

    return c.html(page({
      title: `${details.targetId ?? scanId} — Arniko`,
      heading: details.targetId ?? scanId,
      subtitle: `${details.targetType ?? 'unknown target type'} · ${scanId} · started ${when(details.startedAt)}${
        details.completedAt ? ` · finished ${when(details.completedAt)}` : ''
      }${details.durationMs ? ` · ${duration(details.durationMs)}` : ''}`,
      breadcrumbs: `<a href="/ui">← All scans</a> &middot; ${statusBadge(details.status, census)} &middot; ${signOutForm(pageToken(c))}`,
      notice: notices.length > 0 ? notices.map((notice) => `<p>${notice}</p>`).join('') : null,
      body,
      footer: `Every answer on this page was recorded by this scan when it ran${details.completedAt ? ` (finished ${esc(when(details.completedAt))})` : ''}. The tree it describes may have changed since, and nothing here re-analysed it. Page rendered ${esc(when(new Date()))}.`,
    }));
  });

  /** A post this origin did not render is refused, with the page to render it again. */
  function refusedPost(c: Context): Response {
    c.header('set-cookie', cookieValue(CSRF_COOKIE, randomUUID(), SESSION_SECONDS, isSecure(c)), { append: true });
    return c.html(
      page({
        title: 'Refused — Arniko',
        heading: 'That form did not come from this page',
        subtitle: 'A post without the token this browser was given is refused, because it is how another site could sign you into an account that is not yours.',
        body: `<p><a href="/ui">Sign in again</a></p>`,
      }),
      403
    );
  }

  app.post('/ui/session', async (c) => {
    const form = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
    const stored = readCookie(c.req.header('cookie'), CSRF_COOKIE);
    if (!tokensMatch(form['csrf'], stored)) return refusedPost(c);

    const token = typeof form['token'] === 'string' ? form['token'].trim() : '';
    const principal = token.length > 0 ? await deps.authenticator.principalForToken(token) : null;
    if (!principal) {
      return login(c, false, 401, 'That key did not identify anyone. Check it and try again.');
    }
    const secure = isSecure(c);
    // Only an absolute path inside this surface is a safe place to send a browser
    // after a form post, so the target is not read from the request at all.
    c.header('set-cookie', sessionCookie(token, SESSION_SECONDS, secure), { append: true });
    // The token is rotated with the session, so one captured form cannot be
    // replayed against the next one.
    c.header('set-cookie', cookieValue(CSRF_COOKIE, randomUUID(), SESSION_SECONDS, secure), { append: true });
    return c.redirect('/ui', 303);
  });

  app.post('/ui/logout', async (c) => {
    const form = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
    if (!tokensMatch(form['csrf'], readCookie(c.req.header('cookie'), CSRF_COOKIE))) return refusedPost(c);
    const secure = isSecure(c);
    c.header('set-cookie', sessionCookie('', 0, secure), { append: true });
    c.header('set-cookie', cookieValue(CSRF_COOKIE, '', 0, secure), { append: true });
    return c.redirect('/ui', 303);
  });

  return app;
}

/** Severity reads as a colour, with the word beside it. */
function severityTone(severity: string): Tone {
  switch (severity.toLowerCase()) {
    case 'critical':
    case 'high':
      return 'bad';
    case 'medium':
      return 'warn';
    case 'low':
      return 'info';
    default:
      return 'muted';
  }
}
