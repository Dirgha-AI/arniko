/**
 * Schema-driven option parsing for the command modules that keep their own
 * argument list (`loop`, `graph`, `benchmark`, `knowledge`, `banking`).
 *
 * A heuristic parser treats every `--name` as taking whatever token follows it
 * as its value. That silently consumes the next positional for a boolean
 * (`--json report.json`), turns a value option with nothing after it into
 * `true`, and does not know whether an option is valid at all. Each command
 * therefore declares its options once:
 *
 * - `value` — takes exactly one token (`--out file`, `--out=file`)
 * - `boolean` — never consumes the next token (`--json`, `--json=false`)
 * - `repeatable` — takes one token per occurrence, collected into an array
 *   (`--finding a:1 --finding b:2`)
 *
 * A value option with no token after it (or followed by another option) is
 * reported in `errors`; an option the schema does not know is reported in
 * `unknown` in the form it was written, for the caller to refuse.
 */

export type FlagKind = 'value' | 'boolean' | 'repeatable';

export interface FlagSpec {
  /** Long option name without the leading `--`. */
  name: string;
  kind: FlagKind;
  /** Optional single-dash alias, e.g. `t` for `-t`. */
  short?: string;
}

export type FlagValue = string | boolean | string[];

export type Flags = Record<string, FlagValue>;

export interface ArgvParse {
  positional: string[];
  flags: Flags;
  /** Unknown options, exactly as written (`--foo`, `-x`). */
  unknown: string[];
  /** Reasons the argv is malformed, e.g. a value option with no value. */
  errors: string[];
}

function isOptionToken(token: string): boolean {
  // A lone `-` means stdin throughout Arniko and is a value, never an option.
  return token.length > 1 && token.startsWith('-');
}

export function parseArgs(argv: readonly string[], spec: readonly FlagSpec[]): ArgvParse {
  const byLong = new Map<string, FlagSpec>();
  const byShort = new Map<string, FlagSpec>();
  for (const entry of spec) {
    byLong.set(entry.name, entry);
    if (entry.short !== undefined) byShort.set(entry.short, entry);
  }

  const flags: Flags = {};
  const positional: string[] = [];
  const unknown: string[] = [];
  const errors: string[] = [];

  const assign = (entry: FlagSpec, value: string): void => {
    if (entry.kind !== 'repeatable') {
      flags[entry.name] = value;
      return;
    }
    const existing = flags[entry.name];
    if (Array.isArray(existing)) existing.push(value);
    else flags[entry.name] = [value];
  };

  const readOption = (
    written: string,
    inline: string | undefined,
    entry: FlagSpec | undefined,
    index: number,
  ): number => {
    if (entry === undefined) {
      unknown.push(written);
      return index + 1;
    }
    if (entry.kind === 'boolean') {
      if (inline !== undefined) flags[entry.name] = inline !== 'false' && inline !== '0';
      else flags[entry.name] = true;
      return index + 1;
    }
    if (inline !== undefined) {
      assign(entry, inline);
      return index + 1;
    }
    const next = argv[index + 1];
    if (next === undefined || isOptionToken(next)) {
      errors.push(`option '${written}' requires a value`);
      return index + 1;
    }
    assign(entry, next);
    return index + 2;
  };

  for (let i = 0; i < argv.length; ) {
    const arg = argv[i];
    if (arg === undefined) {
      i += 1;
      continue;
    }
    if (arg === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith('--') && arg.length > 2) {
      const body = arg.slice(2);
      const eq = body.indexOf('=');
      const name = eq >= 0 ? body.slice(0, eq) : body;
      const inline = eq >= 0 ? body.slice(eq + 1) : undefined;
      i = readOption(`--${name}`, inline, byLong.get(name), i);
      continue;
    }
    if (arg.startsWith('-') && arg.length > 1) {
      const body = arg.slice(1);
      const eq = body.indexOf('=');
      const name = eq >= 0 ? body.slice(0, eq) : body;
      const inline = eq >= 0 ? body.slice(eq + 1) : undefined;
      i = readOption(`-${name}`, inline, byShort.get(name), i);
      continue;
    }
    positional.push(arg);
    i += 1;
  }

  return { positional, flags, unknown, errors };
}
