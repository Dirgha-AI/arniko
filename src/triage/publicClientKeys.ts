/**
 * Public client-key context filter for credential findings (rubric v1.1).
 *
 * A public client-side key is not a secret. Firebase web and Android client API
 * keys ship in every client app by design. Google installed-app and desktop
 * OAuth client secrets are not treated as confidential. Public analytics, maps
 * and CrUX keys are embedded in client bundles. The spot-check rubric v1.1
 * (28 December 2026) marks these false positives (policy dependent) unless the
 * key is a server-side or service-account credential, or the repository's own
 * policy treats it as a secret.
 *
 * This module reads the source around a credential finding and classifies it
 * deterministically. Every signal is bound to the reported value: the alert
 * line (with a continuation line when the value sits on its own line) and the
 * object literal or script block that encloses it, never a window of unrelated
 * lines. A value that appears more than once on the alert line is ambiguous and
 * stays reported.
 *
 * - **public_client** (excluded): a Google API key in a Firebase web or Android
 *   config, a `google-services.json` or `GoogleService-Info.plist` file, a
 *   `firebaseApiKey` field, a public maps, analytics or CrUX client bundle, or a
 *   client-side env name; a Google OAuth client secret in an installed-app
 *   client secret JSON or an installed-app, desktop or CLI OAuth client config;
 *   a Supabase anon JWT whose payload names the Supabase issuer and the `anon`
 *   role.
 * - **server** (kept): a service-account JSON, a web OAuth client, a
 *   server-side API key or a Supabase `service_role` JWT.
 * - **unknown** (kept): no decisive signal in the shown context.
 *
 * Only positive evidence of a public client context excludes a finding. A
 * context the filter cannot read or decide stays reported, and a finding a
 * policy rule escalated stays reported.
 */

/** The exclusion ref a public client-key finding carries. */
export const PUBLIC_CLIENT_KEY_EXCLUSION = 'public-client-key';

export type PublicClientKeyKind =
  | 'firebase-web-android-api-key'
  | 'google-installed-app-oauth-client-secret'
  | 'public-analytics-maps-crux-key'
  | 'client-side-env-key'
  | 'supabase-anon-key'
  | 'unknown';

export type PublicClientKeyRole = 'public_client' | 'server' | 'unknown';

export interface PublicClientKeyVerdict {
  role: PublicClientKeyRole;
  kind: PublicClientKeyKind;
  reason: string;
}

/** A finding that carries a location and may already be excluded. */
export interface PublicClientKeyCandidate {
  file?: string;
  line?: number;
  rule?: string;
  ruleId?: string;
  cwe?: string;
  message?: string;
  exclusion?: unknown;
  proof?: unknown;
  metadata?: Record<string, unknown>;
}

/** The source lines around a finding, with the alert line's index. */
export interface PublicClientKeySourceContext {
  lines: readonly string[];
  alertIndex: number;
  file?: string;
  rule?: string;
}

/** How far above the alert line an enclosing object literal or script block may open. */
const MAX_BLOCK_LINES = 80;

/** How many lines the combined enclosing blocks may span. */
const MAX_SCOPE_LINES = 120;

const GOOGLE_API_KEY_VALUE = /\bAIza[0-9A-Za-z_-]{35}\b/;
const GOOGLE_OAUTH_SECRET_VALUE = /\bGOCSPX-[A-Za-z0-9_-]{28}\b/;
const JWT_VALUE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/;

/** Firebase client-config signals, each one sufficient on its own. */
export const FIREBASE_CLIENT_SIGNALS: ReadonlyArray<{ name: string; pattern: RegExp }> = [
  { name: 'firebase-config', pattern: /\bfirebaseConfig\b/i },
  { name: 'firebase-initialize-app', pattern: /\bfirebase\.initializeApp\b/i },
  { name: 'firebase-api-key-field', pattern: /\bfirebaseApiKey\b|\bfirebase_api_key\b/i },
  { name: 'firebase-sign-in-url', pattern: /\bfirebaseSignInUrl\b/i },
  { name: 'firebase-client-host', pattern: /\b[a-z0-9-]+\.firebaseapp\.com\b|\b[a-z0-9-]+\.firebaseio\.com\b/i },
  { name: 'firebase-app-id', pattern: /\b(?:mobilesdk_app_id|google_app_id|gcm_defaultsenderid|messagingSenderId)\b/i },
  { name: 'firebase-auth-domain', pattern: /\bauthDomain\b|\bstorageBucket\b/i },
  { name: 'firebase-core-config', pattern: /\bFirebaseCore-(?:web|Android)\b/i },
];

const PUBLIC_ANALYTICS_SIGNAL =
  /(maps\.googleapis\.com\/maps\/api\/js|maps\.google\.com\/maps|google-analytics\.com\/(?:analytics\.js|gtag\/js)|googletagmanager\.com\/(?:gtag\/js|gtm\.js)|\bgtag\s*\(|chromeuxreport)/i;

const CLIENT_ENV_SIGNAL = /\b(?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|VUE_APP|GATSBY)_[A-Z0-9_]*\b/;

const SERVER_SIGNAL =
  /(service_account|"type"\s*:\s*"service_account"|private_key|google_application_credentials|secretmanager|secret manager|server[- ]side|server side|api server)/i;

const INSTALLED_CLIENT_SIGNAL =
  /("installed"\s*:|installed_app|installedApp|installed-app|\bdesktop\b|\bnative app\b|\belectron\b|\btauri\b|\bandroid\b|\bios\b|\bmobile app\b|(?:^|[^a-z])(?:cli|ide|terminal|tui)(?:[^a-z]|$))/i;

const WEB_CLIENT_SIGNAL = /("web"\s*:|web app|web client|server[- ]side|server side|api server)/i;

const FIREBASE_CONFIG_PATH = /(?:^|\/)(?:google-services\.json|googleservice-info\.plist)$/i;

function matchesOf(text: string, pattern: RegExp): string[] {
  return text.match(new RegExp(pattern.source, 'g')) ?? [];
}

function unknown(reason: string): PublicClientKeyVerdict {
  return { role: 'unknown', kind: 'unknown', reason };
}

function decodeJwtPayload(jwt: string): Record<string, unknown> | null {
  const part = jwt.split('.')[1];
  if (part === undefined) return null;
  try {
    const padded = part.replace(/-/g, '+').replace(/_/g, '/');
    const parsed: unknown = JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
    return parsed !== null && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** True only for the Supabase issuer itself or a Supabase-hosted project. */
function isSupabaseIssuer(issuer: string): boolean {
  const normalized = issuer.trim().toLowerCase();
  if (normalized === 'supabase') return true;
  if (normalized === 'supabase.co' || normalized.endsWith('.supabase.co')) return true;
  try {
    const host = new URL(normalized).hostname.toLowerCase();
    return host === 'supabase.co' || host.endsWith('.supabase.co');
  } catch {
    return false;
  }
}

function classifyJwt(jwt: string): PublicClientKeyVerdict {
  const payload = decodeJwtPayload(jwt);
  if (payload === null) return unknown('The JWT payload could not be decoded.');
  const role = String(payload['role'] ?? '').toLowerCase();
  const issuer = String(payload['iss'] ?? '').toLowerCase();
  const supabase = isSupabaseIssuer(issuer);
  if (role === 'anon' && supabase) {
    return {
      role: 'public_client',
      kind: 'supabase-anon-key',
      reason: 'The JWT payload names the Supabase anon role under the Supabase issuer, the browser credential Supabase documents publishing.',
    };
  }
  if (role === 'service_role' && supabase) {
    return {
      role: 'server',
      kind: 'unknown',
      reason: 'The JWT payload names the Supabase service_role, a server-side credential.',
    };
  }
  return unknown('The JWT payload does not name a Supabase public client role.');
}

function classifyGoogleApiKey(binding: string, scope: string, file: string): PublicClientKeyVerdict {
  if (FIREBASE_CONFIG_PATH.test(file)) {
    return {
      role: 'public_client',
      kind: 'firebase-web-android-api-key',
      reason: 'The key sits in a Firebase client config file, which ships in every client app by design.',
    };
  }
  if (SERVER_SIGNAL.test(scope)) {
    return {
      role: 'server',
      kind: 'unknown',
      reason: 'The context names a service account, a private key or a server-side use.',
    };
  }
  if (FIREBASE_CLIENT_SIGNALS.some((signal) => signal.pattern.test(scope))) {
    return {
      role: 'public_client',
      kind: 'firebase-web-android-api-key',
      reason: 'The key sits in a Firebase web or Android client config, which ships in every client app by design.',
    };
  }
  if (PUBLIC_ANALYTICS_SIGNAL.test(scope)) {
    return {
      role: 'public_client',
      kind: 'public-analytics-maps-crux-key',
      reason: 'The key sits in a public analytics, maps or CrUX client bundle.',
    };
  }
  if (CLIENT_ENV_SIGNAL.test(binding)) {
    return {
      role: 'public_client',
      kind: 'client-side-env-key',
      reason: 'The key is assigned to a client-side environment name.',
    };
  }
  return unknown('The context shows neither a client-side nor a server-side use.');
}

function classifyGoogleOauthSecret(scope: string): PublicClientKeyVerdict {
  if (WEB_CLIENT_SIGNAL.test(scope)) {
    return {
      role: 'server',
      kind: 'unknown',
      reason: 'The context names a web OAuth client or a server-side use.',
    };
  }
  if (INSTALLED_CLIENT_SIGNAL.test(scope)) {
    return {
      role: 'public_client',
      kind: 'google-installed-app-oauth-client-secret',
      reason: 'The secret belongs to an installed-app, desktop or CLI OAuth client, which Google does not treat as confidential.',
    };
  }
  return unknown('The context shows neither an installed-app nor a web OAuth client.');
}

function countBraces(line: string, brace: '{' | '}'): number {
  let count = 0;
  for (const char of line) if (char === brace) count += 1;
  return count;
}

/** The line that closes the block opened at `start`, or null when it does not close. */
function closingBrace(lines: readonly string[], start: number): number | null {
  let balance = 0;
  const last = Math.min(lines.length - 1, start + MAX_SCOPE_LINES * 4);
  for (let i = start; i <= last; i += 1) {
    const line = lines[i] ?? '';
    balance += countBraces(line, '{') - countBraces(line, '}');
    if (balance <= 0) return i;
  }
  return null;
}

/** The balanced `{ … }` blocks that contain the alert line, innermost first. */
function enclosingBlocks(lines: readonly string[], alertIndex: number): Array<{ start: number; end: number }> {
  const blocks: Array<{ start: number; end: number }> = [];
  const first = Math.max(0, alertIndex - MAX_BLOCK_LINES);
  let depth = 0;
  for (let i = alertIndex; i >= first; i -= 1) {
    const line = lines[i] ?? '';
    depth += countBraces(line, '}') - countBraces(line, '{');
    if (depth < 0) {
      const end = closingBrace(lines, i);
      if (end !== null) blocks.push({ start: i, end });
      depth = 0;
    }
  }
  return blocks;
}

/** The `<script> … </script>` blocks that contain the alert line, innermost first. */
function enclosingScripts(lines: readonly string[], alertIndex: number): Array<{ start: number; end: number }> {
  const blocks: Array<{ start: number; end: number }> = [];
  const first = Math.max(0, alertIndex - MAX_BLOCK_LINES);
  for (let i = alertIndex; i >= first; i -= 1) {
    if (!/<script\b/i.test(lines[i] ?? '')) continue;
    for (let j = Math.max(i, alertIndex); j < lines.length; j += 1) {
      if (/<\/script>/i.test(lines[j] ?? '')) {
        blocks.push({ start: i, end: j });
        break;
      }
    }
  }
  return blocks;
}

/**
 * The text a signal is read from: the alert line, plus the previous line when
 * the value sits on its own continuation line, plus the enclosing object
 * literals or script blocks while their combined span stays within the limit.
 */
function sourceScope(lines: readonly string[], alertIndex: number, file: string): { binding: string; scope: string } {
  const alertLine = lines[alertIndex] ?? '';
  const previous = alertIndex > 0 ? (lines[alertIndex - 1] ?? '').trimEnd() : '';
  const binding = /[=:(\[]$/.test(previous) ? `${previous}\n${alertLine}` : alertLine;
  const blocks = /\.html?$/i.test(file) ? enclosingScripts(lines, alertIndex) : enclosingBlocks(lines, alertIndex);
  let start = alertIndex;
  let end = alertIndex;
  for (const block of blocks) {
    const nextStart = Math.min(start, block.start);
    const nextEnd = Math.max(end, block.end);
    if (nextEnd - nextStart + 1 > MAX_SCOPE_LINES) break;
    start = nextStart;
    end = nextEnd;
  }
  return { binding, scope: lines.slice(start, end + 1).join('\n') };
}

/** Classifies a credential finding from the source around it. */
export function classifyPublicClientKey(context: PublicClientKeySourceContext): PublicClientKeyVerdict {
  const { lines, alertIndex, file = '', rule = '' } = context;
  const alertLine = lines[alertIndex] ?? '';
  const { binding, scope } = sourceScope(lines, alertIndex, file);
  const ruleLower = rule.toLowerCase();
  const jwtRule = ruleLower.includes('secret.jwt') || /(?:^|[\s.])jwt(?:$|[\s.])/.test(ruleLower);
  const googleApiKeyRule = ruleLower.includes('gcp-api-key') || ruleLower.includes('google-api-key');
  const googleOauthRule = ruleLower.includes('gcp-oauth-client-secret') || ruleLower.includes('google-oauth-client-secret');
  const genericRule = ruleLower.includes('generic-api-key');

  const apiKeys = matchesOf(alertLine, GOOGLE_API_KEY_VALUE);
  const oauthSecrets = matchesOf(alertLine, GOOGLE_OAUTH_SECRET_VALUE);
  const jwts = matchesOf(alertLine, JWT_VALUE);

  if (jwtRule) {
    if (jwts.length !== 1) return unknown('The alert line does not hold exactly one JWT.');
    return classifyJwt(jwts[0] as string);
  }
  if (googleApiKeyRule) {
    if (apiKeys.length !== 1) return unknown('The alert line does not hold exactly one Google API key.');
    return classifyGoogleApiKey(binding, scope, file);
  }
  if (googleOauthRule) {
    if (oauthSecrets.length !== 1) return unknown('The alert line does not hold exactly one Google OAuth client secret.');
    return classifyGoogleOauthSecret(scope);
  }
  if (genericRule) {
    const total = apiKeys.length + oauthSecrets.length + jwts.length;
    if (total !== 1) return unknown('The alert line does not hold exactly one recognisable client-key value.');
    if (jwts.length === 1) return classifyJwt(jwts[0] as string);
    if (apiKeys.length === 1) return classifyGoogleApiKey(binding, scope, file);
    return classifyGoogleOauthSecret(scope);
  }
  return unknown('The finding is not a Google or Supabase client-key rule.');
}

/** True when the finding is a credential rule this filter governs. */
export function isPublicClientKeyFinding(finding: PublicClientKeyCandidate): boolean {
  const rule = `${finding.rule ?? ''} ${finding.ruleId ?? ''}`.toLowerCase();
  return (
    rule.includes('gcp-api-key') ||
    rule.includes('google-api-key') ||
    rule.includes('gcp-oauth-client-secret') ||
    rule.includes('google-oauth-client-secret') ||
    rule.includes('secret.jwt') ||
    rule.includes('generic-api-key')
  );
}

/**
 * Mark public client-key findings as excluded by the `public-client-key` rule.
 *
 * The finding stays in the document as `not_applicable` with the exclusion
 * named, so the count is visible. A finding another rule already excluded keeps
 * that exclusion; a finding a policy rule escalated stays reported; a finding
 * whose source cannot be read, or whose context does not decide, stays reported.
 */
export function excludePublicClientKeyFindings<T extends PublicClientKeyCandidate>(
  findings: T[],
  readSource: (file: string) => string | null
): T[] {
  return findings.map((finding) => {
    if (finding.exclusion || finding.metadata?.['policyEscalated'] === true || !isPublicClientKeyFinding(finding)) {
      return finding;
    }
    const file = finding.file;
    const line = finding.line;
    if (typeof file !== 'string' || file === '' || typeof line !== 'number' || line < 1) return finding;
    const source = readSource(file);
    if (source === null) return finding;
    const lines = source.split(/\r?\n/);
    const verdict = classifyPublicClientKey({
      lines,
      alertIndex: line - 1,
      file,
      rule: `${finding.rule ?? ''} ${finding.ruleId ?? ''}`,
    });
    if (verdict.role !== 'public_client') return finding;
    const excluded = { ...finding, exclusion: { kind: 'exclusion_rule' as const, ref: PUBLIC_CLIENT_KEY_EXCLUSION } };
    // The resolver reads a proof before it reads an exclusion, so an excluded
    // finding that carried one would keep its state and the exclusion would
    // silently not apply.
    delete excluded.proof;
    return excluded;
  });
}
