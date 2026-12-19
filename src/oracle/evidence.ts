/**
 * The evidence builder.
 *
 * A `proved` outcome is a claim that something happened on a live system. The
 * record of that claim has to survive three readers: the reviewer who reruns it,
 * the customer who audits it, and a later process that checks nobody edited it.
 * This module is what makes those three read the same bytes.
 *
 * Three decisions do the work:
 *
 * 1. **Canonical form.** Keys are sorted recursively and no insignificant
 *    whitespace is emitted, so two recorders that saw the same exchange hash the
 *    same document. Volatile fields — timestamps, latency, per-request ids — are
 *    normalised by the caller before the transcript reaches here; a value that
 *    changes on every run cannot be part of a digest that is meant to be
 *    reproducible. Header *names* are likewise the caller's to normalise: this
 *    module hashes them exactly as given, because silently lowercasing them
 *    would also silently drop one of two keys that collapse.
 * 2. **Domain separation.** The digest is taken over a tagged object rather than
 *    over the bare transcript list, so a future change to the form gets a new tag
 *    instead of quietly invalidating every digest already in the record.
 * 3. **Redaction at the boundary.** A replay command is written into the same
 *    record as the digest, and a reviewer will paste it into a shell. Credentials
 *    are replaced before the string is stored, and again when the record is
 *    verified — a stored command that still carries a secret fails verification
 *    rather than being trusted.
 */

import { createHash } from 'node:crypto';
import { canonicalJson } from '../contract/canonical.js';
import type { Digest } from '../contract/types.js';
import type { ScopeVerdict } from '../scope/types.js';
import type { DynamicEvidence, OracleKind, Transcript } from './types.js';

/**
 * The tag the digest is taken over. Bump it when the canonical form changes:
 * old digests then fail as `digest-mismatch` against new ones, which is the
 * honest outcome, rather than as a spurious tamper.
 */
export const EVIDENCE_DIGEST_DOMAIN = 'arniko.oracle.evidence/1';

const SHA256 = /^sha256:[0-9a-f]{64}$/;

/** `sha256:` plus the hex digest of the body bytes. A transcript stores this, never the body. */
export function digestBody(body: string | Uint8Array): Digest {
  const bytes = typeof body === 'string' ? Buffer.from(body, 'utf8') : body;
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

/** sha256 over canonical(domain + oracle + transcripts). */
export function transcriptDigest(oracle: OracleKind, transcripts: readonly Transcript[]): Digest {
  const text = canonicalJson({ domain: EVIDENCE_DIGEST_DOMAIN, oracle, transcripts });
  return `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;
}

/** Why a transcript cannot be evidence, or null when it can. Index is used in the message. */
function transcriptProblem(transcript: Transcript, index: number): string | null {
  const at = `transcript ${index}`;
  if (transcript.request.method.trim().length === 0) return `${at}: the request has no method`;
  if (transcript.request.url.trim().length === 0) return `${at}: the request has no url`;
  if (transcript.evidenceRef.trim().length === 0) return `${at}: evidenceRef is empty, so the bytes cannot be found again`;
  if (!SHA256.test(transcript.response.bodyDigest)) {
    return `${at}: response.bodyDigest is not a sha256 digest: ${JSON.stringify(transcript.response.bodyDigest)}`;
  }
  const status = transcript.response.status;
  if (!Number.isInteger(status) || status < 100 || status > 599) {
    return `${at}: response.status is not an HTTP status: ${String(status)}`;
  }
  return null;
}

/**
 * Header names whose values are credentials. Compared case-insensitively, and
 * deliberately a denylist of names rather than a pattern over values: a header
 * called `Authorization` is a credential whatever it happens to contain.
 */
const SENSITIVE_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'api-key',
  'x-csrf-token',
]);

const REDACTED_VALUE = '<redacted>';

/**
 * A copy of the headers with credential values replaced. Transcripts are hashed
 * and stored, so a raw `Authorization` value in one would be a credential kept
 * in the evidence record — and digested, which makes it harder, not easier, to
 * remove later. Redaction happens before the digest is taken, so the stored
 * transcript and the digest always describe the same redacted bytes.
 */
function sanitiseHeaders(headers: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    out[name] = SENSITIVE_HEADERS.has(name.toLowerCase()) ? REDACTED_VALUE : value;
  }
  return out;
}

/** A copy of the transcript with both header sets sanitised. Digests and refs are untouched. */
function sanitiseTranscript(transcript: Transcript): Transcript {
  return {
    ...transcript,
    request: { ...transcript.request, headers: sanitiseHeaders(transcript.request.headers) },
    response: { ...transcript.response, headers: sanitiseHeaders(transcript.response.headers) },
  };
}

/** The first sensitive header still carrying a real value, or null. `<redacted>` and empty are not carries. */
function carriedSecret(transcript: Transcript, index: number): string | null {
  const sides = [
    ['request', transcript.request.headers],
    ['response', transcript.response.headers],
  ] as const;
  for (const [side, headers] of sides) {
    for (const [name, value] of Object.entries(headers)) {
      if (SENSITIVE_HEADERS.has(name.toLowerCase()) && value.length > 0 && value !== REDACTED_VALUE) {
        return `transcript ${index}: the ${side} carries a ${name} header that is not redacted`;
      }
    }
  }
  return null;
}

/** Evidence may only rest on requests a mandate allowed. A deny in the list is a bug in the caller, not a detail. */
function scopeProblem(verdicts: readonly ScopeVerdict[]): string | null {
  const denied = verdicts.find((verdict) => verdict.decision === 'deny');
  if (denied?.decision === 'deny') {
    return `a scope verdict denied a request (${denied.reason}: ${denied.detail}), so this evidence did not proceed under authority`;
  }
  if (!verdicts.some((verdict) => verdict.decision === 'allow')) {
    return 'no scope verdict allows the requests in this evidence: an unauthorised request is not evidence';
  }
  return null;
}

export interface EvidenceInput {
  readonly oracle: OracleKind;
  readonly transcripts: readonly Transcript[];
  /** Redacted before it is stored. Passed through `redactReplayCommand` unconditionally. */
  readonly replayCommand: string;
  readonly scopeVerdicts: readonly ScopeVerdict[];
  /** Defaults to now. Excluded from the digest: it is volatile and says nothing about the exchange. */
  readonly executedAt?: string;
}

/**
 * Assemble `DynamicEvidence`.
 *
 * Refuses the three inputs that would produce a proof object that proves nothing:
 * no transcripts, a transcript whose body digest is not a digest, and scope
 * verdicts that deny the requests the evidence claims to rest on.
 */
export function buildEvidence(input: EvidenceInput): DynamicEvidence {
  if (input.transcripts.length === 0) {
    throw new Error('evidence needs at least one transcript: an oracle that observed nothing proves nothing');
  }
  input.transcripts.forEach((transcript, index) => {
    const problem = transcriptProblem(transcript, index);
    if (problem) throw new Error(problem);
  });
  const verdictProblem = scopeProblem(input.scopeVerdicts);
  if (verdictProblem) throw new Error(verdictProblem);

  const replayCommand = redactReplayCommand(input.replayCommand);
  if (replayCommand.trim().length === 0) {
    throw new Error('evidence needs a replay command: a reviewer who cannot rerun the exchange is reading an assertion');
  }

  const executedAt = input.executedAt ?? new Date().toISOString();
  if (Number.isNaN(Date.parse(executedAt))) {
    throw new Error(`executedAt is not an ISO 8601 instant: ${JSON.stringify(executedAt)}`);
  }

  const transcripts = input.transcripts.map(sanitiseTranscript);
  return {
    oracle: input.oracle,
    transcripts,
    transcriptDigest: transcriptDigest(input.oracle, transcripts),
    replayCommand,
    scopeVerdicts: [...input.scopeVerdicts],
    executedAt,
  };
}

export type EvidenceFailure =
  | 'no-transcripts'
  | 'unverifiable-transcript'
  | 'transcript-carries-secret'
  | 'scope-denied'
  | 'scope-not-allowed'
  | 'digest-malformed'
  | 'digest-mismatch'
  | 'replay-command-missing'
  | 'replay-command-unredacted';

export type EvidenceVerification =
  | { readonly ok: true; readonly transcriptDigest: Digest }
  | { readonly ok: false; readonly reason: EvidenceFailure; readonly detail: string };

/**
 * Recompute the digest and check the record still says what it said.
 *
 * The order is deliberate: structure first (an unreadable record cannot be
 * checked), then secret carriage and scope (the checks on what the record
 * *contains*), then the digest (the tamper check), then the replay command
 * (the check that a secret did not get written into the record after it was
 * built). Scope verdicts and the replay command sit outside the digest — the
 * contract takes the digest over the transcripts and oracle parameters — so
 * they are checked directly here rather than assumed covered by it.
 */
export function verifyEvidence(evidence: DynamicEvidence): EvidenceVerification {
  if (evidence.transcripts.length === 0) {
    return {
      ok: false,
      reason: 'no-transcripts',
      detail: 'the evidence carries no transcript, so the digest covers nothing and the record proves nothing',
    };
  }
  for (const [index, transcript] of evidence.transcripts.entries()) {
    const problem = transcriptProblem(transcript, index);
    if (problem) return { ok: false, reason: 'unverifiable-transcript', detail: problem };
  }
  for (const [index, transcript] of evidence.transcripts.entries()) {
    const carried = carriedSecret(transcript, index);
    if (carried) return { ok: false, reason: 'transcript-carries-secret', detail: carried };
  }
  const verdictProblem = scopeProblem(evidence.scopeVerdicts);
  if (verdictProblem) {
    const denied = evidence.scopeVerdicts.some((verdict) => verdict.decision === 'deny');
    return { ok: false, reason: denied ? 'scope-denied' : 'scope-not-allowed', detail: verdictProblem };
  }
  if (!SHA256.test(evidence.transcriptDigest)) {
    return {
      ok: false,
      reason: 'digest-malformed',
      detail: `transcriptDigest is not a sha256 digest: ${JSON.stringify(evidence.transcriptDigest)}`,
    };
  }

  const recomputed = transcriptDigest(evidence.oracle, evidence.transcripts);
  if (recomputed !== evidence.transcriptDigest) {
    return {
      ok: false,
      reason: 'digest-mismatch',
      detail: `recomputed ${recomputed.slice(0, 20)}… over the stored transcripts, which does not match the recorded ${evidence.transcriptDigest.slice(0, 20)}…: the record changed after it was built`,
    };
  }

  if (evidence.replayCommand.trim().length === 0) {
    return {
      ok: false,
      reason: 'replay-command-missing',
      detail: 'the evidence has no replay command, so a reviewer cannot reproduce the exchange',
    };
  }
  const secrets = unredactedSecrets(evidence.replayCommand);
  if (secrets.length > 0) {
    return {
      ok: false,
      reason: 'replay-command-unredacted',
      detail: `the replay command still carries ${secrets.join(', ')}; the record must not hold a credential a reviewer could paste into a shell`,
    };
  }

  return { ok: true, transcriptDigest: recomputed };
}

/** What kind of secret a replay command was carrying. Named so a failure says what leaked without printing it. */
export type SecretKind =
  | 'authorization-header'
  | 'cookie-header'
  | 'api-key-header'
  | 'bearer-token'
  | 'user-credentials'
  | 'cookie-flag'
  | 'oauth2-bearer-flag'
  | 'url-userinfo'
  | 'query-credential';

const REDACTED = REDACTED_VALUE;

interface RedactionRule {
  readonly kind: SecretKind;
  mask(text: string): string;
}

/**
 * Header values run to the end of the shell word, which is why a header with a
 * value must be quoted — as curl requires it to be when the value contains a
 * space. An unquoted header runs to the end of the line and is over-redacted,
 * which is the safe direction to be wrong in: the rest of the command is still
 * runnable, and the part that was lost was the credential.
 */
const RULES: readonly RedactionRule[] = [
  {
    kind: 'authorization-header',
    mask: (text) => text.replace(/\b(proxy-authorization|authorization)\s*:\s*[^'"\r\n]*/gi, (_, name: string) => `${name}: ${REDACTED}`),
  },
  {
    kind: 'cookie-header',
    mask: (text) => text.replace(/\b(set-cookie|cookie)\s*:\s*[^'"\r\n]*/gi, (_, name: string) => `${name}: ${REDACTED}`),
  },
  {
    kind: 'api-key-header',
    mask: (text) =>
      text.replace(/\b(x-api-key|x-auth-token|api-key|x-csrf-token)\s*:\s*[^'"\r\n]*/gi, (_, name: string) => `${name}: ${REDACTED}`),
  },
  {
    kind: 'bearer-token',
    mask: (text) => text.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{4,}/g, `Bearer ${REDACTED}`),
  },
  {
    kind: 'user-credentials',
    mask: (text) => text.replace(/(^|\s)(--user|-u)(\s+)('[^']*'|"[^"]*"|\S+)/g, (_, lead: string, flag: string, space: string) => `${lead}${flag}${space}${REDACTED}`),
  },
  {
    kind: 'cookie-flag',
    mask: (text) => text.replace(/(^|\s)(--cookie|-b)(\s+)('[^']*'|"[^"]*"|\S+)/g, (_, lead: string, flag: string, space: string) => `${lead}${flag}${space}${REDACTED}`),
  },
  {
    kind: 'oauth2-bearer-flag',
    mask: (text) => text.replace(/(^|\s)(--oauth2-bearer)(\s+)('[^']*'|"[^"]*"|\S+)/g, (_, lead: string, flag: string, space: string) => `${lead}${flag}${space}${REDACTED}`),
  },
  {
    kind: 'url-userinfo',
    mask: (text) => text.replace(/(\bhttps?:\/\/)[^\s/@'"]+:[^\s/@'"]+@/g, (_, scheme: string) => `${scheme}${REDACTED}@`),
  },
  {
    // Over-redaction on purpose: a query parameter that names a credential is a
    // credential even when the value turns out to be a placeholder.
    kind: 'query-credential',
    mask: (text) =>
      text.replace(
        /([?&](?:access[_-]?token|token|api[_-]?key|apikey|secret|password|passwd|sig|signature|session|sessionid|auth)=)[^&\s'"]*/gi,
        (_, prefix: string) => `${prefix}${REDACTED}`,
      ),
  },
];

/** Replace every credential the rules recognise. Idempotent: running it twice gives the same string. */
export function redactReplayCommand(command: string): string {
  let out = command;
  for (const rule of RULES) out = rule.mask(out);
  return out;
}

/**
 * The kinds of secret still present. Each rule is applied to the original text
 * independently, so a later rule is not hidden by an earlier rule's masking.
 */
export function unredactedSecrets(command: string): readonly SecretKind[] {
  return RULES.filter((rule) => rule.mask(command) !== command).map((rule) => rule.kind);
}
