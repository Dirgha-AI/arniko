/**
 * The session matrix: who may act, for which tenant, with which credential.
 *
 * A verification run needs more than one identity to see an access-control
 * failure: actor A owns a resource, actor B is not supposed to reach it. This
 * module makes those identities explicit — a fixed role set, tenant isolation
 * that no role can bypass, and a credential that can be applied to a request
 * without ever being stored in the transcript.
 */

import { createHash } from 'node:crypto';
import type { Transcript } from '../oracle/types.js';

/** The closed role set. A role outside this list is refused, never defaulted. */
export type Role = 'viewer' | 'member' | 'admin';

export const ROLES: readonly Role[] = ['viewer', 'member', 'admin'];

export type Action = 'read' | 'create' | 'update' | 'delete';

/** What a principal is trying to act on. The tenant is mandatory: isolation is not optional. */
export interface Resource {
  readonly tenant: string;
  readonly kind?: string;
  readonly id?: string;
}

export interface Credential {
  /** `header` sends the value verbatim; `bearer` prefixes `Bearer `; `cookie` sends the value verbatim. */
  readonly kind: 'header' | 'bearer' | 'cookie';
  /** Header name to set (e.g. `authorization`, `cookie`, `x-api-key`). */
  readonly name: string;
  /** The raw secret. Never written into a transcript or a redacted header map. */
  readonly value: string;
}

export interface Principal {
  readonly id: string;
  readonly role: Role;
  readonly tenant: string;
  readonly credential: Credential;
}

const ROLE_ACTIONS: Readonly<Record<Role, ReadonlySet<Action>>> = {
  viewer: new Set<Action>(['read']),
  member: new Set<Action>(['read', 'create', 'update']),
  admin: new Set<Action>(['read', 'create', 'update', 'delete']),
};

function isRole(value: string): value is Role {
  return (ROLES as readonly string[]).includes(value);
}

function validatePrincipal(principal: Principal, seen: Set<string>): void {
  if (principal.id.trim().length === 0) throw new Error('principal id must not be empty');
  if (seen.has(principal.id)) throw new Error(`duplicate principal id: ${principal.id}`);
  seen.add(principal.id);
  if (!isRole(principal.role)) {
    throw new Error(`unknown role ${JSON.stringify(principal.role)}: roles are ${ROLES.join(', ')}`);
  }
  if (principal.tenant.trim().length === 0) throw new Error(`principal ${principal.id} has no tenant`);
  const { kind, name, value } = principal.credential;
  if (kind !== 'header' && kind !== 'bearer' && kind !== 'cookie') {
    throw new Error(`principal ${principal.id} has an unknown credential kind: ${JSON.stringify(kind)}`);
  }
  if (name.trim().length === 0) throw new Error(`principal ${principal.id} has a credential with no header name`);
  if (value.length === 0) throw new Error(`principal ${principal.id} has a credential with an empty value`);
}

/**
 * At least two users, two roles and two tenants: a matrix with one of each
 * cannot express a cross-tenant or cross-role observation.
 */
export class SessionMatrix {
  readonly principals: readonly Principal[];

  constructor(principals: readonly Principal[]) {
    if (!Array.isArray(principals)) throw new Error('SessionMatrix needs a list of principals');
    const seen = new Set<string>();
    for (const principal of principals) validatePrincipal(principal, seen);
    const users = new Set(principals.map((p) => p.id));
    const roles = new Set(principals.map((p) => p.role));
    const tenants = new Set(principals.map((p) => p.tenant));
    if (users.size < 2) throw new Error('SessionMatrix needs at least 2 users');
    if (roles.size < 2) throw new Error('SessionMatrix needs at least 2 roles');
    if (tenants.size < 2) throw new Error('SessionMatrix needs at least 2 tenants');
    this.principals = principals.map((principal) => ({
      ...principal,
      credential: { ...principal.credential },
    }));
  }

  /** Find a principal by id, or undefined when it is not in this matrix. */
  get(id: string): Principal | undefined {
    return this.principals.find((principal) => principal.id === id);
  }

  /**
   * Permission predicate. Tenant isolation is checked first and holds for every
   * role, including `admin`: a tenant-a principal can never act on tenant-b.
   * An unknown action or unknown role is refused.
   */
  can(principal: Principal, action: Action | string, resource: Resource): boolean {
    if (!isRole(principal.role)) return false;
    if (typeof resource?.tenant !== 'string' || resource.tenant.length === 0) return false;
    if (principal.tenant !== resource.tenant) return false;
    return ROLE_ACTIONS[principal.role].has(action as Action);
  }
}

/** Convenience constructor; the class constructor is the validating entry point. */
export function createSessionMatrix(principals: readonly Principal[]): SessionMatrix {
  return new SessionMatrix(principals);
}

/**
 * A principal plus the credential applied to a request.
 *
 * `applyTo` returns a new header map and never mutates the caller's headers.
 * `redactedHeaders` injects the same credential with its value replaced by
 * `[redacted]`, so a transcript can record the header name without the secret.
 */
export class Actor {
  readonly principal: Principal;

  constructor(principal: Principal) {
    this.principal = principal;
  }

  get id(): string {
    return this.principal.id;
  }

  get role(): Role {
    return this.principal.role;
  }

  get tenant(): string {
    return this.principal.tenant;
  }

  private injectedValue(redacted: boolean): string {
    const { kind, value } = this.principal.credential;
    const secret = redacted ? '[redacted]' : value;
    return kind === 'bearer' ? `Bearer ${secret}` : secret;
  }

  private setHeader(headers: Readonly<Record<string, string>>, value: string): Record<string, string> {
    const name = this.principal.credential.name;
    const out: Record<string, string> = {};
    const lower = name.toLowerCase();
    for (const [key, existing] of Object.entries(headers)) {
      if (key.toLowerCase() === lower) continue;
      out[key] = existing;
    }
    out[name] = value;
    return out;
  }

  /** A new header map with this actor's credential injected. */
  applyTo(headers: Readonly<Record<string, string>> = {}): Record<string, string> {
    return this.setHeader(headers, this.injectedValue(false));
  }

  /** A new header map with the credential header present but its value replaced by `[redacted]`. */
  redactedHeaders(headers: Readonly<Record<string, string>> = {}): Record<string, string> {
    return this.setHeader(headers, this.injectedValue(true));
  }
}

export interface ReplayRequest {
  readonly method: string;
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}

export interface ReplayResponse {
  readonly status: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body: string | Uint8Array;
}

export type SendRequest = (
  request: {
    readonly method: string;
    readonly url: string;
    readonly headers: Record<string, string>;
    readonly body?: string;
  },
) => Promise<ReplayResponse> | ReplayResponse;

export interface ReplayOutcome {
  readonly status: number;
  readonly bodyDigest: string;
}

export interface ActorTranscript {
  readonly actorId: string;
  readonly transcript: Transcript;
  readonly outcome: ReplayOutcome;
}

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

const REDACTED = '[redacted]';

/** `sha256:` plus the hex digest of the body bytes. */
export function digestBody(body: string | Uint8Array): string {
  const bytes = typeof body === 'string' ? Buffer.from(body, 'utf8') : body;
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

function scrubValue(text: string, secret: string): string {
  if (secret.length === 0) return text;
  return text.split(secret).join(REDACTED);
}

/** Redact credential-shaped headers and any echoed secret value. */
function redactHeaders(
  headers: Readonly<Record<string, string>>,
  secrets: readonly string[],
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (SENSITIVE_HEADERS.has(name.toLowerCase())) {
      out[name] = value === REDACTED || value === `Bearer ${REDACTED}` ? value : REDACTED;
      continue;
    }
    let scrubbed = value;
    for (const secret of secrets) scrubbed = scrubValue(scrubbed, secret);
    out[name] = scrubbed;
  }
  return out;
}

function scrubSecrets(text: string, secrets: readonly string[]): string {
  let out = text;
  for (const secret of secrets) out = scrubValue(out, secret);
  return out;
}

/**
 * Send the same request once per actor, with each actor's credential applied.
 *
 * Each returned transcript is attributable to its actor (`actorId` and an
 * `evidenceRef` naming it), and every header stored in it is redacted: the
 * request carries the redacted credential header and the response has sensitive
 * headers and any echoed secret value replaced. A send that throws propagates
 * rather than producing a transcript for a response that never arrived.
 */
export async function multiActorReplay(
  request: ReplayRequest,
  actors: readonly Actor[],
  send: SendRequest,
): Promise<ActorTranscript[]> {
  if (actors.length === 0) throw new Error('multiActorReplay needs at least one actor');
  const seen = new Set<string>();
  for (const actor of actors) {
    if (seen.has(actor.id)) throw new Error(`duplicate actor in replay: ${actor.id}`);
    seen.add(actor.id);
  }

  const secrets = actors.map((actor) => actor.principal.credential.value);
  const results: ActorTranscript[] = [];
  for (const [index, actor] of actors.entries()) {
    const headers = actor.applyTo(request.headers ?? {});
    const response = await send({
      method: request.method,
      url: request.url,
      headers,
      ...(request.body !== undefined ? { body: request.body } : {}),
    });
    const bodyDigest = digestBody(response.body);
    const requestHeaders = redactHeaders(actor.redactedHeaders(request.headers ?? {}), secrets);
    const responseHeaders = redactHeaders(response.headers ?? {}, secrets);
    const transcript: Transcript = {
      request: {
        method: request.method,
        url: scrubSecrets(request.url, secrets),
        headers: requestHeaders,
        ...(request.body !== undefined ? { bodyDigest: digestBody(request.body) } : {}),
      },
      response: {
        status: response.status,
        headers: responseHeaders,
        bodyDigest,
      },
      evidenceRef: `session:${actor.id}:${index}`,
    };
    results.push({
      actorId: actor.id,
      transcript,
      outcome: { status: response.status, bodyDigest },
    });
  }
  return results;
}

/**
 * True when two different actors received the same response body digest.
 *
 * This is the BOLA signal: actor B reading the resource actor A owns. Digest
 * equality is a signal, not proof by itself — a public resource, a shared error
 * page or an identical empty body can produce the same digest across actors.
 * Pair it with an ownership check and the differential evidence before calling
 * anything proved.
 */
export function sameResource(transcripts: readonly ActorTranscript[]): boolean {
  const seen = new Map<string, string>();
  for (const item of transcripts) {
    const digest = item.transcript.response.bodyDigest;
    if (digest.length === 0) continue;
    const owner = seen.get(digest);
    if (owner !== undefined && owner !== item.actorId) return true;
    if (owner === undefined) seen.set(digest, item.actorId);
  }
  return false;
}
