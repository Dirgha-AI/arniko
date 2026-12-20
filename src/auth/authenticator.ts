import { MIN_API_KEY_LENGTH, digestsEqual, hashToken, looksLikeApiKey } from './keys.js';
import { IdentityStore, developmentPrincipal, type TenancyDb } from './store.js';
import type { Principal } from './types.js';
import { logger } from '../observability/logger.js';

/**
 * The only development credential that exists without configuration. It is
 * refused whenever `NODE_ENV` is `production`.
 */
export const DEFAULT_DEVELOPMENT_KEY = 'arniko-dev-insecure-token';

export type AuthMode =
  | 'database'
  | 'database+env-allowlist'
  | 'env-allowlist'
  | 'development-key'
  | 'unconfigured';

export interface AuthOptions {
  production: boolean;
  /** Legacy `ARNIKO_API_KEYS` allowlist, comma separated. Hashed at boot. */
  envApiKeys?: string[];
  /** Overrides the built-in development token. Non-production only. */
  developmentKey?: string | null;
}

export interface AuthReport {
  mode: AuthMode;
  /** Keys held in the database. */
  databaseKeys: number;
  /** Keys in the environment allowlist, counted after hashing. */
  envKeys: number;
  /** Whether a tenant exists that a credential resolves into. */
  tenant: 'database' | 'development';
  /** One line, written to the log at boot. */
  description: string;
}

/**
 * Resolves bearer tokens to principals.
 *
 * Credential resolution order: a digest stored in `arniko_api_keys`, then the
 * environment allowlist, then - in development only, and only when nothing
 * else is configured - the development token. There is no anonymous path and
 * no header is trusted.
 */
export class Authenticator {
  private readonly store: IdentityStore | null;
  private readonly production: boolean;
  private readonly envKeys: string[];
  private readonly envDigests: string[];
  private readonly developmentKey: string | null;
  private developmentDigest: string | null = null;
  private mode: AuthMode = 'unconfigured';
  private started = false;

  constructor(db: TenancyDb | null, options: AuthOptions) {
    this.store = db ? new IdentityStore(db) : null;
    this.production = options.production;
    this.envKeys = (options.envApiKeys ?? [])
      .map((key) => key.trim())
      .filter((key) => key.length > 0);
    this.envDigests = this.envKeys.map(hashToken);
    this.developmentKey = options.developmentKey ?? null;
  }

  /**
   * Decide how this process authenticates and refuse to run in production
   * without a credential. Must be awaited before the server accepts requests.
   */
  async start(): Promise<AuthReport> {
    // A key below the minimum the verifier accepts would hash to a digest no
    // request can ever match, and the process would boot announcing auth is on
    // while answering 401 to that key for as long as it runs. Refuse instead.
    const tooShort = this.envKeys.filter((key) => key.length < MIN_API_KEY_LENGTH);
    if (tooShort.length > 0) {
      throw new Error(
        `[auth] refusing to start: ARNIKO_API_KEYS contains ${tooShort.length} key(s) shorter than ` +
          `${MIN_API_KEY_LENGTH} characters, the shortest bearer token this service accepts. Such a key ` +
          `could never authenticate, so every request bearing it would be refused. Set keys of at least ` +
          `${MIN_API_KEY_LENGTH} characters (scripts/create-api-key.mjs issues them) or remove the short ones.`
      );
    }

    let databaseKeys = 0;
    if (this.store) {
      try {
        databaseKeys = await this.store.countActiveKeys();
      } catch (error) {
        if (this.production) {
          throw new Error(
            `[auth] refusing to start: NODE_ENV=production and the API key store could not be read (${error instanceof Error ? error.message : String(error)})`
          );
        }
        logger.warn('auth.key_store_unreadable', { err: error });
      }
    }

    const hasEnv = this.envDigests.length > 0;

    if (hasEnv) {
      this.mode = databaseKeys > 0 ? 'database+env-allowlist' : 'env-allowlist';
      await this.ensureTenant();
    } else if (databaseKeys > 0) {
      this.mode = 'database';
    } else if (this.production) {
      throw new Error(
        [
          '[auth] refusing to start: NODE_ENV=production and no API key is configured.',
          'Issue one with `node scripts/create-api-key.mjs --email … --organisation …` and point',
          'ARNIKO_DATABASE_URL at that database, or set ARNIKO_API_KEYS for a single-tenant',
          'deployment. An unauthenticated production server is not a supported configuration.',
        ].join(' ')
      );
    } else {
      this.mode = 'development-key';
      this.developmentDigest = hashToken(this.developmentKey ?? DEFAULT_DEVELOPMENT_KEY);
      await this.ensureTenant();
    }

    this.started = true;
    const base = {
      mode: this.mode,
      databaseKeys,
      envKeys: this.envDigests.length,
      tenant: (this.store ? 'database' : 'development') as AuthReport['tenant'],
    };
    return { ...base, description: this.describe(base) };
  }

  private describe(report: Pick<AuthReport, 'mode' | 'databaseKeys' | 'envKeys'>): string {
    switch (report.mode) {
      case 'database':
        return `[auth] bearer authentication enabled: ${report.databaseKeys} key(s) in arniko_api_keys.`;
      case 'database+env-allowlist':
        return `[auth] bearer authentication enabled: ${report.databaseKeys} key(s) in arniko_api_keys, plus ${report.envKeys} environment key(s) acting inside the 'development' organisation. Environment keys are a single-tenant bootstrap; seed keys in arniko_api_keys for per-tenant identity.`;
      case 'env-allowlist':
        return `[auth] bearer authentication enabled from ARNIKO_API_KEYS (${report.envKeys} key(s), hashed at boot). Every request acts as owner of the 'development' organisation. This is a single-tenant bootstrap, not per-tenant identity: seed arniko_api_keys instead.`;
      case 'development-key':
        return `[auth] DEVELOPMENT MODE: no API key is configured, so the documented development token '${this.developmentKey ?? DEFAULT_DEVELOPMENT_KEY}' is accepted as owner of the 'development' organisation. Set ARNIKO_API_KEYS or seed arniko_api_keys before exposing this server.`;
      default:
        return '[auth] no credential configured: every API request is refused.';
    }
  }

  /**
   * The development token to show a local browser, or null in every other
   * mode. Only the already-public development credential, and only when
   * this process actually resolved to development-key mode at start() —
   * a login page naming a token that authenticates nobody would be worse
   * than silence (audit F7). Null before start() by construction.
   */
  developmentKeyHint(): string | null {
    return this.mode === 'development-key'
      ? (this.developmentKey ?? DEFAULT_DEVELOPMENT_KEY)
      : null;
  }

  private async ensureTenant(): Promise<void> {
    if (!this.store) return;
    try {
      await this.store.ensureDevelopmentTenant();
    } catch (error) {
      logger.warn('auth.development_tenant_failed', { err: error });
    }
  }

  /** Resolve a presented token, or null when it identifies nobody. */
  async principalForToken(token: string): Promise<Principal | null> {
    if (!looksLikeApiKey(token)) return null;
    const digest = hashToken(token);

    if (this.store) {
      try {
        const principal = await this.store.principalForDigest(digest);
        if (principal) return principal;
      } catch (error) {
        logger.error('auth.key_lookup_failed', { err: error });
      }
    }

    if (this.envDigests.some((known) => digestsEqual(known, digest))) {
      return developmentPrincipal('env-allowlist');
    }

    if (this.developmentDigest && digestsEqual(this.developmentDigest, digest)) {
      return developmentPrincipal('development-key');
    }

    return null;
  }

  /** Which credential sources this process accepts, for `/health` and logs. */
  get status(): {
    mode: AuthMode;
    started: boolean;
    production: boolean;
    envKeys: number;
  } {
    return {
      mode: this.mode,
      started: this.started,
      production: this.production,
      envKeys: this.envDigests.length,
    };
  }
}

/** Build an authenticator from the process environment. */
export function authenticatorFromEnv(db: TenancyDb | null): Authenticator {
  return new Authenticator(db, {
    production: (process.env.NODE_ENV ?? 'development') === 'production',
    envApiKeys: (process.env.ARNIKO_API_KEYS ?? '').split(','),
    developmentKey: process.env.ARNIKO_DEV_API_KEY ?? null,
  });
}
