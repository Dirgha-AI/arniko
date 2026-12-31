/**
 * Structured JSON logs.
 *
 * One object per line, never a formatted string: a log aggregator can index the
 * fields, and a field name cannot be confused with a value. The writer also
 * enforces the rule that matters for a security scanner — a matched secret must
 * never reach a log. Two mechanisms do that:
 *
 * - fields whose name says they hold a credential (`authorization`, `apiKey`,
 *   `token`, and so on) are replaced wholesale, which covers a caller that logs
 *   a whole header object;
 * - every string value is scanned for the shapes secrets come in — provider
 *   tokens, bearer headers, private key blocks, Arniko's own API keys — and the
 *   match is replaced, which covers a caller that logs a message body.
 *
 * The `evidence` field of a finding is always dropped: it is, by definition, the
 * text that matched a secret.
 *
 * Lines go to stderr. Stdout belongs to the command: `arniko scan --format
 * sarif` prints a SARIF document there, and a log line in the middle of it is a
 * corrupt document, not a log. A container runtime captures both streams.
 */

import { currentRequest } from './context.js';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface LogFields {
  [key: string]: unknown;
}

export interface Logger {
  /** The level in force right now, which a `.env` loaded after import may have changed. */
  readonly level: LogLevel;
  debug(message: string, fields?: LogFields): void;
  info(message: string, fields?: LogFields): void;
  warn(message: string, fields?: LogFields): void;
  error(message: string, fields?: LogFields): void;
  /** A logger that adds `bindings` to every line it writes. */
  child(bindings: LogFields): Logger;
}

/** Where a finished line goes. Injected so tests can read what was logged. */
export type LogSink = (line: string) => void;

const LEVEL_RANK: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

export const REDACTED = '[redacted]';
export const OMITTED = '[omitted]';

/** Field names that hold a credential. Matched case-insensitively on the whole name. */
const SECRET_KEY_PATTERN =
  /(secret|password|passwd|token|authorization|api[-_]?key|apikey|cookie|credential|private[-_]?key|passphrase)/i;

/** Field names whose value is the text that matched a secret. */
const EVIDENCE_KEY_PATTERN = /^(evidence|match|matched|raw|rawmatch|snippet)$/i;

interface SecretShape {
  pattern: RegExp;
  replacement: string;
}

/**
 * The shapes a secret takes in the wild. Each keeps a short recognisable prefix
 * so a redacted line still says what kind of secret it was, and loses every
 * character an attacker could use.
 */
const SECRET_SHAPES: SecretShape[] = [
  { pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, replacement: '[redacted private key]' },
  { pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, replacement: REDACTED },
  { pattern: /\bgh[pousr]_[A-Za-z0-9]{16,}\b/g, replacement: REDACTED },
  { pattern: /\bgithub_pat_[A-Za-z0-9_]{16,}\b/g, replacement: REDACTED },
  { pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: REDACTED },
  { pattern: /\barniko_sk_[A-Za-z0-9_-]{8,}\b/g, replacement: REDACTED },
  { pattern: /\bsk_live_[A-Za-z0-9]{10,}\b/g, replacement: REDACTED },
  { pattern: /\bAIza[0-9A-Za-z_-]{20,}\b/g, replacement: REDACTED },
  { pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, replacement: REDACTED },
  { pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi, replacement: `Bearer ${REDACTED}` },
];

/** Whether `value` contains anything that looks like a credential. */
export function looksLikeSecret(value: string): boolean {
  return SECRET_SHAPES.some(({ pattern }) => {
    pattern.lastIndex = 0;
    return pattern.test(value);
  });
}

/** Replaces every secret shape inside one string. */
export function redactString(value: string): string {
  let result = value;
  for (const { pattern, replacement } of SECRET_SHAPES) {
    result = result.replace(pattern, replacement);
  }
  return result;
}

const MAX_DEPTH = 6;

/**
 * One field, redacted by its name first and its value second.
 *
 * The name rule runs at the top level as well as inside nested objects: a
 * caller logging `{ authorization: header }` and one logging a whole request
 * object are the same mistake a day apart.
 */
function redactEntry(key: string, value: unknown, depth = 0, seen = new WeakSet<object>()): unknown {
  if (EVIDENCE_KEY_PATTERN.test(key)) return OMITTED;
  if (SECRET_KEY_PATTERN.test(key)) return REDACTED;
  return redactValue(value, depth, seen);
}

function redactValue(value: unknown, depth = 0, seen = new WeakSet<object>()): unknown {
  if (typeof value === 'string') return redactString(value);
  if (value === null || typeof value !== 'object') return value;
  if (depth >= MAX_DEPTH) return '[truncated]';
  if (seen.has(value as object)) return '[circular]';
  seen.add(value as object);

  if (value instanceof Error) {
    return {
      name: value.name,
      message: redactString(value.message),
      // A stack names file paths, which is what an operator needs; it can also
      // carry an argument from an error message, so it is redacted too.
      stack: value.stack ? redactString(value.stack) : undefined,
    };
  }
  if (Array.isArray(value)) return value.map((item) => redactValue(item, depth + 1, seen));
  if (value instanceof Date) return value.toISOString();

  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    out[key] = redactEntry(key, item, depth + 1, seen);
  }
  return out;
}

export interface LoggerOptions {
  /**
   * The threshold, or a function returning it.
   *
   * A function is how the process logger handles `.env`: `server.ts` loads the
   * file in its own body, and every import is evaluated before that body runs,
   * so a level read once at import would miss `ARNIKO_LOG_LEVEL` from the file
   * the operator actually configured.
   */
  level?: LogLevel | (() => LogLevel);
  /** Defaults to `arniko`. */
  service?: string;
  /** Defaults to stderr for every level. */
  sink?: LogSink;
  /** Fixed fields on every line, for example `{ version: '0.2.0' }`. */
  base?: LogFields;
  /** Defaults to `new Date().toISOString()`. */
  now?: () => string;
}

/** Whether `value` is a level name, for parsing `ARNIKO_LOG_LEVEL`. */
export function isLogLevel(value: unknown): value is LogLevel {
  return typeof value === 'string' && value.toLowerCase() in LEVEL_RANK;
}

export function createLogger(options: LoggerOptions = {}): Logger {
  const levelSource = options.level ?? 'info';
  const resolveLevel = (): LogLevel =>
    typeof levelSource === 'function' ? levelSource() : levelSource;
  const service = options.service ?? 'arniko';
  const now = options.now ?? (() => new Date().toISOString());
  const sink: LogSink = options.sink ?? (() => undefined);
  const base: LogFields = options.base ?? {};

  const emit = (lineLevel: LogLevel, message: string, bindings: LogFields, fields?: LogFields): void => {
    if (LEVEL_RANK[lineLevel] < LEVEL_RANK[resolveLevel()]) return;

    const request = currentRequest();
    const record: Record<string, unknown> = {
      ts: now(),
      level: lineLevel,
      service,
      msg: redactString(message),
      ...(base as Record<string, unknown>),
    };

    if (request) {
      // The ambient fields are redacted like any other: a caller can put
      // anything in `X-Request-Id`, including its own API key, and the logger
      // is the single place that has to notice.
      record.request_id = redactString(request.requestId);
      if (request.userId) record.user_id = redactString(request.userId);
      if (request.organisationId) record.organisation_id = redactString(request.organisationId);
    }

    for (const [key, value] of Object.entries({ ...bindings, ...(fields ?? {}) })) {
      // An explicit field wins over the ambient one: a caller that names the
      // request id knows better than the storage context does.
      record[key] = redactEntry(key, value);
    }

    const line = `${JSON.stringify(record)}\n`;
    if (options.sink) {
      sink(line);
    } else {
      process.stderr.write(line);
    }
  };

  const make = (bindings: LogFields): Logger => ({
    get level() {
      return resolveLevel();
    },
    debug: (message, fields) => emit('debug', message, bindings, fields),
    info: (message, fields) => emit('info', message, bindings, fields),
    warn: (message, fields) => emit('warn', message, bindings, fields),
    error: (message, fields) => emit('error', message, bindings, fields),
    child: (extra) => make({ ...bindings, ...extra }),
  });

  return make({});
}

/** A CLI flag's level. Null lets `ARNIKO_LOG_LEVEL` decide. */
let levelOverride: LogLevel | null = null;

/** Sets the level a CLI verbosity flag asked for; `null` clears it. */
export function setLogLevelOverride(level: LogLevel | null): void {
  levelOverride = level;
}

/** The level `ARNIKO_LOG_LEVEL` names, or `info` when unset or unrecognised. */
export function logLevelFromEnv(env: NodeJS.ProcessEnv = process.env): LogLevel {
  if (levelOverride !== null) return levelOverride;
  const raw = env.ARNIKO_LOG_LEVEL?.trim().toLowerCase();
  return isLogLevel(raw) ? raw : 'info';
}

/** The process-wide logger, with its level read on every line from `ARNIKO_LOG_LEVEL`. */
export const logger: Logger = createLogger({ level: () => logLevelFromEnv() });
