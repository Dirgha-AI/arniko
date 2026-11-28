import type { Context, MiddlewareHandler } from 'hono';
import { bindPrincipal } from '../observability/context.js';
import type { Authenticator } from './authenticator.js';
import type { ApiEnv, Principal } from './types.js';

/**
 * The bearer token on a request, or null.
 *
 * `Authorization: Bearer <token>` is the documented form. `X-API-Key` is
 * accepted because the middleware this replaces read it; both carry the same
 * secret and neither is preferred.
 */
export function credentialFromRequest(c: Context): string | null {
  const authorization = c.req.header('authorization');
  if (authorization) {
    const [scheme, ...rest] = authorization.trim().split(/\s+/);
    const value = rest.join(' ');
    if (scheme && scheme.toLowerCase() === 'bearer' && value.length > 0) return value;
  }
  const headerKey = c.req.header('x-api-key');
  if (headerKey && headerKey.trim().length > 0) return headerKey.trim();
  return null;
}

/**
 * Authenticate every request under the mount point.
 *
 * A request without a credential, or with one that identifies nobody, is
 * refused here; nothing downstream ever sees it. `x-user-id` is not read at
 * all, so a client cannot name a tenant by header.
 */
export function requireAuth(authenticator: Authenticator): MiddlewareHandler<ApiEnv> {
  return async (c, next) => {
    const token = credentialFromRequest(c);
    if (!token) {
      c.header('WWW-Authenticate', 'Bearer realm="arniko"');
      return c.json(
        { error: 'Unauthorized', message: 'A bearer token is required: Authorization: Bearer <api-key>' },
        401
      );
    }

    const principal = await authenticator.principalForToken(token);
    if (!principal) {
      c.header('WWW-Authenticate', 'Bearer realm="arniko", error="invalid_token"');
      return c.json({ error: 'Unauthorized', message: 'The bearer token is not valid' }, 401);
    }

    c.set('principal', principal);
    // Whatever the request goes on to log is attributable to this person and
    // this tenant, without every call site passing them along.
    bindPrincipal(principal.userId, principal.organisationId);
    return await next();
  };
}

/**
 * The principal for a request. Handlers mounted under `/api/*` always have
 * one; a router mounted without the middleware answers 401 rather than
 * falling back to an anonymous identity.
 */
export function getPrincipal(c: Context<ApiEnv>): Principal | null {
  return c.get('principal') ?? null;
}

export function unauthorized(c: Context<ApiEnv>): Response {
  c.header('WWW-Authenticate', 'Bearer realm="arniko"');
  return c.json({ error: 'Unauthorized', message: 'This endpoint requires authentication' }, 401);
}
