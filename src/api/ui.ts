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
 *
 * The page is plain HTML with an inline stylesheet and no client JavaScript. A
 * reader in an air-gapped install gets the whole surface from the one process
 * that already serves the API.
 */

import { randomUUID, timingSafeEqual } from 'node:crypto';
import { Hono, type Context } from 'hono';
import { HistoryCursorError, type ArnikoOrchestrator, type ScanStatus } from '../orchestrator.js';
import type { Authenticator } from '../auth/authenticator.js';
import type { AuditService } from '../audit/auditService.js';
import { credentialFromRequest } from '../auth/middleware.js';
import type { ApiEnv, Principal } from '../auth/types.js';
import { scanCensus, type ScanCensus } from '../coverage/census.js';
import { STATE_WORDS } from '../contract/present.js';
import { FINDING_STATES, type FindingFix, type FindingState } from '../contract/types.js';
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
    // In development-key mode the server log already names the token; the
    // page a first-time local user actually sees must name it too, or the
    // dashboard is a dead end (audit F7). Null in every real mode.
    const devKey = deps.authenticator.developmentKeyHint();
    return page({
      title: 'Sign in — Arniko',
      heading: 'Sign in to the Arniko dashboard',
      subtitle: 'The dashboard reads the scans your API key can read. Paste the key once and this browser keeps it in a cookie for twelve hours.',
      body: `<form class="login" method="post" action="/ui/session">
<input type="hidden" name="csrf" value="${esc(options.csrf)}">
<label for="token">API key</label>
<input id="token" name="token" type="password" autocomplete="current-password" required autofocus>
${devKey ? `<p>Development mode: no API key is configured on this server, so the documented development token <code>${esc(devKey)}</code> signs you in as owner of the <code>development</code> organisation. Do not expose this server beyond your own machine in this mode.</p>` : ''}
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

    const scannerRows = stated.scanners.map((scanner) => [
      `<code>${esc(scanner.tool)}</code>`,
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
        (() => {
          const fixes = Array.isArray(finding.fixes) ? (finding.fixes as FindingFix[]) : [];
          if (fixes.length === 0) return '';
          return fixes
            .map((fix) => {
              const path = fix.upgradePath.length > 0
                ? fix.upgradePath.map((step) => `${step.from} to ${step.to} (${step.delta}${step.satisfiesDeclaredRange === null ? '' : step.satisfiesDeclaredRange ? ', in range' : ', outside declared range'})`).join('; ')
                : 'none';
              return `<dt>Fix suggestion (${esc(fix.remediationClass)})</dt><dd><code>${esc(fix.fixedVersion ?? 'no fixed version available')}</code>` +
                `${fix.devOnly ? ' · development-only' : ''}${fix.direct ? ' · direct dependency' : ''}` +
                `<br><span class="muted">Upgrade path: ${esc(path)}</span>` +
                `<br><span class="muted">Acceptance reference: <code>${esc(fix.acceptanceReference)}</code></span></dd>`;
            })
            .join('');
        })(),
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
<h2>The files it read</h2>
${fileSection}
<h2>Scanners</h2>
${stated.scanners.length === 0 ? empty('This scan has no scanner reports. A record with none cannot say whether anything ran.') : table(['Scanner', 'Status', 'Duration', 'Findings', 'Reason and accounting'], scannerRows)}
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
