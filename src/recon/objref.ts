/**
 * Object-reference harvesting and cross-probe planning.
 *
 * Response bodies leak identifiers (UUIDs, numeric path ids, `id` fields,
 * email addresses). Harvesting them lets a later verification step try the
 * same object under a second identity — a BOLA candidate. This module is pure:
 * it extracts, plans and reads digests; it sends nothing and proves nothing.
 */

export type ObjectRefKind = 'uuid' | 'numeric' | 'email' | 'id';

export interface ObjectRef {
  readonly kind: ObjectRefKind;
  readonly value: string;
  /** The matched source text, kept for provenance. */
  readonly raw: string;
}

export interface CrossProbe {
  readonly ref: ObjectRef;
  readonly method: string;
  readonly path: string;
}

export interface ObjectRefEndpoint {
  readonly method: string;
  readonly path: string;
}

export interface ObjectRefTranscript {
  readonly actorId: string;
  readonly bodyDigest: string;
  readonly status: number;
}

export interface SameObjectResult {
  readonly sameDigestAcrossActors: boolean;
  readonly actors: string[];
}

const MAX_REFS = 200;
const MAX_PROBES = 200;

const UUID_V4 = /[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/gi;
const NUMERIC_PATH_ID = /\/([A-Za-z][A-Za-z0-9_-]*)\/(\d+)(?=[/?#"'\s]|$)/g;
const ID_FIELD = /"id"\s*:\s*"([^"]+)"/g;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

/**
 * Find object references in a response body (JSON or plain text).
 *
 * Recognises UUID v4, numeric ids in `/users/123`-style paths, JSON `id`
 * fields with string values, and email addresses. Results are deduplicated by
 * kind and value (first occurrence wins) and capped at 200, in a fixed
 * pattern order: uuid, numeric, id, email.
 */
export function harvestReferences(bodyText: string): ObjectRef[] {
  const out: ObjectRef[] = [];
  const seen = new Set<string>();

  const push = (kind: ObjectRefKind, value: string, raw: string): boolean => {
    if (out.length >= MAX_REFS) return false;
    const key = `${kind}:${value}`;
    if (seen.has(key)) return true;
    seen.add(key);
    out.push({ kind, value, raw });
    return true;
  };

  for (const match of bodyText.matchAll(UUID_V4)) {
    const value = match[0];
    if (!push('uuid', value, value)) return out;
  }

  for (const match of bodyText.matchAll(NUMERIC_PATH_ID)) {
    const value = match[2];
    if (!value) continue;
    if (!push('numeric', value, match[0])) return out;
  }

  for (const match of bodyText.matchAll(ID_FIELD)) {
    const value = match[1];
    if (!value) continue;
    if (!push('id', value, match[0])) return out;
  }

  for (const match of bodyText.matchAll(EMAIL)) {
    const value = match[0];
    if (!push('email', value, value)) return out;
  }

  return out;
}

const PLACEHOLDER_SEGMENT = /^(?::[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}|\d+)$/;

function hasPlaceholder(path: string): boolean {
  return path.split('/').some((segment) => PLACEHOLDER_SEGMENT.test(segment));
}

function substitute(path: string, value: string): string {
  return path
    .split('/')
    .map((segment) => (PLACEHOLDER_SEGMENT.test(segment) ? value : segment))
    .join('/');
}

/**
 * Plan candidate cross-identity probes for harvested references against
 * templated endpoints.
 *
 * An endpoint qualifies when any path segment is a placeholder (`:id`,
 * `{id}`, `:userId`, `{userId}`, or a numeric segment). Every placeholder in
 * that path is substituted with the reference value. Order is deterministic:
 * reference order, then endpoint order. Capped at 200 probes.
 */
export function planCrossProbes(
  refs: readonly ObjectRef[],
  endpoints: readonly ObjectRefEndpoint[],
): CrossProbe[] {
  const probes: CrossProbe[] = [];
  for (const ref of refs) {
    for (const endpoint of endpoints) {
      if (probes.length >= MAX_PROBES) return probes;
      if (!hasPlaceholder(endpoint.path)) continue;
      probes.push({
        ref,
        method: endpoint.method,
        path: substitute(endpoint.path, ref.value),
      });
    }
  }
  return probes;
}

/**
 * Detect the BOLA signal: two distinct actors received the same 2xx response
 * body digest.
 *
 * A digest match is a signal, not proof — a public resource, a shared error
 * page or an identical empty body can collide across actors. It must be paired
 * with ownership and differential evidence before anything is called proved.
 * Non-2xx responses and empty digests never contribute. `actors` lists the
 * distinct actor ids that share a duplicate 2xx digest, in first-seen order.
 */
export function sameObjectSignal(transcripts: readonly ObjectRefTranscript[]): SameObjectResult {
  const firstActor = new Map<string, string>();
  const matchingDigests = new Set<string>();
  const actors: string[] = [];
  const seenActors = new Set<string>();

  for (const item of transcripts) {
    if (item.status < 200 || item.status >= 300) continue;
    if (item.bodyDigest.length === 0) continue;
    const prior = firstActor.get(item.bodyDigest);
    if (prior === undefined) {
      firstActor.set(item.bodyDigest, item.actorId);
      continue;
    }
    if (prior === item.actorId) continue;
    matchingDigests.add(item.bodyDigest);
  }

  if (matchingDigests.size === 0) return { sameDigestAcrossActors: false, actors };

  for (const item of transcripts) {
    if (item.status < 200 || item.status >= 300) continue;
    if (!matchingDigests.has(item.bodyDigest)) continue;
    if (seenActors.has(item.actorId)) continue;
    seenActors.add(item.actorId);
    actors.push(item.actorId);
  }

  return { sameDigestAcrossActors: true, actors };
}
