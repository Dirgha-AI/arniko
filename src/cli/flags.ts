/**
 * One flag-arity table for delegated command parsers.
 *
 * A parser that guesses whether the next token is a value turns a boolean flag
 * into a value option: `arniko loop --json report` consumes the subcommand, and
 * `arniko graph build --full ./tree` stores the path in the boolean and indexes
 * the default target instead. Each command declares which options take a value
 * and which never do, so a boolean never consumes the next token and a value
 * option never silently falls back to its default.
 */

export interface FlagSchema {
  /** Options that take a value. */
  value: ReadonlySet<string>;
  /** Options that never take a value. */
  boolean: ReadonlySet<string>;
  /** Value options that may be repeated, collected into an array. */
  repeatable?: ReadonlySet<string>;
}

export type FlagValue = string | boolean | string[];

export interface ParsedFlags {
  positional: string[];
  flags: Record<string, FlagValue>;
  /** Options the command does not know, as written. */
  unknown: string[];
  /** Supplied options that cannot be used as written. */
  errors: string[];
}

function looksLikeOption(token: string): boolean {
  return token !== '-' && token.startsWith('-');
}

export function parseFlags(argv: string[], schema: FlagSchema): ParsedFlags {
  const flags: Record<string, FlagValue> = {};
  const positional: string[] = [];
  const unknown: string[] = [];
  const errors: string[] = [];

  const setValue = (key: string, value: string): void => {
    if (schema.repeatable?.has(key)) {
      const existing = flags[key];
      const list = Array.isArray(existing) ? existing : typeof existing === 'string' ? [existing] : [];
      list.push(value);
      flags[key] = list;
      return;
    }
    flags[key] = value;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) continue;

    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const key = eq > 0 ? arg.slice(2, eq) : arg.slice(2);
      const inline = eq > 0 ? arg.slice(eq + 1) : undefined;
      const written = `--${key}`;
      if (key.length === 0) {
        positional.push(arg);
        continue;
      }
      if (schema.boolean.has(key)) {
        if (inline === undefined || inline === 'true' || inline === '1') {
          flags[key] = true;
        } else if (inline === 'false' || inline === '0') {
          flags[key] = false;
        } else {
          errors.push(`${written} is a yes/no flag; '${inline}' is not one of true, false, 1, 0`);
        }
        continue;
      }
      if (!schema.value.has(key)) {
        unknown.push(written);
        continue;
      }
      if (inline !== undefined) {
        if (inline.length === 0) errors.push(`${written} needs a value`);
        else setValue(key, inline);
        continue;
      }
      const next = argv[i + 1];
      if (next === undefined || looksLikeOption(next)) {
        errors.push(`${written} needs a value`);
        continue;
      }
      setValue(key, next);
      i += 1;
      continue;
    }

    if (arg.startsWith('-') && arg.length > 1) {
      const key = arg.slice(1);
      const written = `-${key}`;
      if (schema.boolean.has(key)) {
        flags[key] = true;
        continue;
      }
      if (!schema.value.has(key)) {
        unknown.push(written);
        continue;
      }
      const next = argv[i + 1];
      if (next === undefined || looksLikeOption(next)) {
        errors.push(`${written} needs a value`);
        continue;
      }
      setValue(key, next);
      i += 1;
      continue;
    }

    positional.push(arg);
  }

  return { positional, flags, unknown, errors };
}

export function flagString(flags: Record<string, FlagValue>, key: string): string | undefined {
  const value = flags[key];
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value[value.length - 1];
  return undefined;
}

export function flagTrue(flags: Record<string, FlagValue>, key: string): boolean {
  const value = flags[key];
  return value === true || value === 'true' || value === '1';
}
