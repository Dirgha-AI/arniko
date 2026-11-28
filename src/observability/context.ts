/**
 * Per-request context.
 *
 * The request id is carried in async-local storage rather than threaded through
 * every function, so any log line written while a request is being served picks
 * it up and an operator can follow one request through the scanner pool with a
 * single `grep`.
 */

import { AsyncLocalStorage } from 'node:async_hooks';

export interface RequestContext {
  requestId: string;
  /** Set once authentication has resolved, so a log line names the tenant. */
  userId?: string;
  organisationId?: string;
}

const storage = new AsyncLocalStorage<RequestContext>();

/** Runs `fn` with `context` visible to `currentRequest()`. */
export function runWithRequest<T>(context: RequestContext, fn: () => T): T {
  return storage.run(context, fn);
}

/** The context of the request being served, or undefined outside a request. */
export function currentRequest(): RequestContext | undefined {
  return storage.getStore();
}

/**
 * Attaches identity to the running request's context.
 *
 * A log line written after authentication is attributable to a person; one
 * written before it is not, and says so by omission rather than by guessing.
 */
export function bindPrincipal(userId: string, organisationId: string): void {
  const context = storage.getStore();
  if (!context) return;
  context.userId = userId;
  context.organisationId = organisationId;
}
