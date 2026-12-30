/**
 * A small, clean-room TOML reader for rule packs.
 *
 * Rule packs use a deliberately narrow slice of TOML: scalar strings and
 * numbers, booleans, arrays of strings, inline tables, `[table]` headers and
 * `[[array-of-tables]]` headers. This reader exists so the credential loader
 * has no parser dependency of its own and can reject malformed input with a
 * line number instead of guessing.
 *
 * It is not a general TOML implementation and does not claim to be one. Keys,
 * tables, arrays, comments, single/double quoted strings (including the triple
 * quoted multiline forms), integers and floats are supported. Dates, dotted
 * key paths in assignments, and table redefinition checks are not.
 */

export type TomlValue = string | number | boolean | TomlValue[] | TomlTable;
export interface TomlTable {
  [key: string]: TomlValue;
}

export class TomlParseError extends Error {
  constructor(
    message: string,
    readonly line: number,
    readonly column: number
  ) {
    super(`TOML line ${line}, column ${column}: ${message}`);
    this.name = 'TomlParseError';
  }
}

class Parser {
  private index = 0;
  private line = 1;
  private column = 1;

  constructor(private readonly text: string) {}

  parse(): TomlTable {
    const root: TomlTable = Object.create(null) as TomlTable;
    let current: TomlTable = root;

    for (;;) {
      this.skipTrivia(true);
      if (this.atEnd()) break;
      const char = this.peek();
      if (char === '[') {
        current = this.parseHeader(root);
        this.expectLineEnd();
        continue;
      }
      const keys = this.parseKeyPath();
      this.skipHorizontal();
      this.expect('=');
      this.skipHorizontal();
      const value = this.parseValue();
      this.assign(current, keys, value);
      this.expectLineEnd();
    }
    return root;
  }

  private atEnd(): boolean {
    return this.index >= this.text.length;
  }

  private peek(offset = 0): string {
    return this.text[this.index + offset] ?? '';
  }

  private advance(): string {
    const char = this.text[this.index] ?? '';
    this.index += 1;
    if (char === '\n') {
      this.line += 1;
      this.column = 1;
    } else {
      this.column += 1;
    }
    return char;
  }

  private error(message: string): TomlParseError {
    return new TomlParseError(message, this.line, this.column);
  }

  private skipHorizontal(): void {
    for (;;) {
      const char = this.peek();
      if (char === ' ' || char === '\t' || char === '\r') this.advance();
      else break;
    }
  }

  private skipComment(): void {
    if (this.peek() !== '#') return;
    while (!this.atEnd() && this.peek() !== '\n') this.advance();
  }

  /** Whitespace, comments and optionally newlines between statements or values. */
  private skipTrivia(newlines: boolean): void {
    for (;;) {
      const char = this.peek();
      if (char === ' ' || char === '\t' || char === '\r') {
        this.advance();
        continue;
      }
      if (char === '#') {
        this.skipComment();
        continue;
      }
      if (newlines && char === '\n') {
        this.advance();
        continue;
      }
      break;
    }
  }

  private expectLineEnd(): void {
    this.skipHorizontal();
    this.skipComment();
    if (this.atEnd()) return;
    if (this.peek() === '\n') {
      this.advance();
      return;
    }
    throw this.error(`expected a line break, found '${this.peek()}'`);
  }

  private expect(expected: string): void {
    if (this.peek() !== expected) {
      throw this.error(`expected '${expected}', found '${this.peek() || 'end of file'}'`);
    }
    this.advance();
  }

  private parseHeader(root: TomlTable): TomlTable {
    this.expect('[');
    const isArray = this.peek() === '[';
    if (isArray) this.advance();

    const segments: string[] = [];
    for (;;) {
      this.skipHorizontal();
      segments.push(this.parseSingleKey());
      this.skipHorizontal();
      if (this.peek() === '.') {
        this.advance();
        continue;
      }
      break;
    }
    this.expect(']');
    if (isArray) this.expect(']');
    if (segments.length === 0) throw this.error('a table header names no table');

    let node: TomlTable = root;
    for (let at = 0; at < segments.length - 1; at += 1) {
      const segment = segments[at] as string;
      const existing = node[segment];
      if (Array.isArray(existing)) {
        const last = existing[existing.length - 1];
        if (last === undefined || typeof last !== 'object' || Array.isArray(last)) {
          throw this.error(`table '${segment}' is an array with no table entry`);
        }
        node = last as TomlTable;
      } else if (existing !== undefined && typeof existing === 'object' && !Array.isArray(existing)) {
        node = existing as TomlTable;
      } else if (existing === undefined) {
        const created: TomlTable = Object.create(null) as TomlTable;
        node[segment] = created;
        node = created;
      } else {
        throw this.error(`'${segment}' is already a scalar, not a table`);
      }
    }

    const last = segments[segments.length - 1] as string;
    if (isArray) {
      const existing = node[last];
      const list = Array.isArray(existing) ? existing : [];
      if (existing !== undefined && !Array.isArray(existing)) {
        throw this.error(`'${last}' is already a table, not an array of tables`);
      }
      const created: TomlTable = Object.create(null) as TomlTable;
      list.push(created);
      node[last] = list;
      return created;
    }
    const existing = node[last];
    if (existing === undefined) {
      const created: TomlTable = Object.create(null) as TomlTable;
      node[last] = created;
      return created;
    }
    if (typeof existing === 'object' && !Array.isArray(existing)) return existing as TomlTable;
    throw this.error(`'${last}' is already a value, not a table`);
  }

  private parseKeyPath(): string[] {
    const keys: string[] = [];
    for (;;) {
      this.skipHorizontal();
      keys.push(this.parseSingleKey());
      this.skipHorizontal();
      if (this.peek() === '.') {
        this.advance();
        continue;
      }
      break;
    }
    return keys;
  }

  private parseSingleKey(): string {
    const char = this.peek();
    let key: string;
    if (char === '"' || char === "'") {
      key = this.parseString();
    } else {
      const start = this.index;
      while (/[A-Za-z0-9_-]/.test(this.peek())) this.advance();
      if (this.index === start) throw this.error(`expected a key, found '${this.peek() || 'end of file'}'`);
      key = this.text.slice(start, this.index);
    }
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw this.error(`unsafe key '${key}'`);
    }
    return key;
  }

  private assign(table: TomlTable, keys: string[], value: TomlValue): void {
    let node = table;
    for (let at = 0; at < keys.length - 1; at += 1) {
      const segment = keys[at] as string;
      const existing = node[segment];
      if (existing === undefined) {
        const created: TomlTable = Object.create(null) as TomlTable;
        node[segment] = created;
        node = created;
      } else if (typeof existing === 'object' && !Array.isArray(existing)) {
        node = existing as TomlTable;
      } else {
        throw this.error(`'${segment}' is already a value, not a table`);
      }
    }
    const last = keys[keys.length - 1] as string;
    if (last in node) throw this.error(`duplicate key '${last}'`);
    node[last] = value;
  }

  private parseValue(): TomlValue {
    const char = this.peek();
    if (char === '"' || char === "'") return this.parseString();
    if (char === '[') return this.parseArray();
    if (char === '{') return this.parseInlineTable();
    if (char === 't' || char === 'f') return this.parseBoolean();
    return this.parseNumber();
  }

  private parseBoolean(): boolean {
    if (this.text.startsWith('true', this.index)) {
      for (let at = 0; at < 4; at += 1) this.advance();
      return true;
    }
    if (this.text.startsWith('false', this.index)) {
      for (let at = 0; at < 5; at += 1) this.advance();
      return false;
    }
    throw this.error('expected a boolean');
  }

  private parseNumber(): number {
    const start = this.index;
    if (this.peek() === '+' || this.peek() === '-') this.advance();
    let digits = 0;
    while (/[0-9]/.test(this.peek())) {
      this.advance();
      digits += 1;
    }
    if (this.peek() === '.') {
      this.advance();
      while (/[0-9]/.test(this.peek())) {
        this.advance();
        digits += 1;
      }
    }
    if (this.peek() === 'e' || this.peek() === 'E') {
      this.advance();
      if (this.peek() === '+' || this.peek() === '-') this.advance();
      while (/[0-9]/.test(this.peek())) {
        this.advance();
        digits += 1;
      }
    }
    const raw = this.text.slice(start, this.index);
    if (digits === 0 || raw === '' || !/^[+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/.test(raw)) {
      throw this.error(`expected a value, found '${raw || this.peek() || 'end of file'}'`);
    }
    const value = Number(raw);
    if (!Number.isFinite(value)) throw this.error(`number '${raw}' is not finite`);
    return value;
  }

  private parseString(): string {
    const quote = this.peek();
    const triple = this.text.startsWith(`${quote}${quote}${quote}`, this.index);
    if (triple) {
      this.advance();
      this.advance();
      this.advance();
      // TOML strips a newline that immediately follows the opening delimiter.
      if (this.peek() === '\n') this.advance();
      else if (this.peek() === '\r' && this.peek(1) === '\n') {
        this.advance();
        this.advance();
      }
      let out = '';
      for (;;) {
        if (this.atEnd()) throw this.error('unterminated multiline string');
        if (this.text.startsWith(`${quote}${quote}${quote}`, this.index)) {
          this.advance();
          this.advance();
          this.advance();
          return out;
        }
        if (quote === '"' && this.peek() === '\\') {
          this.advance();
          out += this.parseEscape();
        } else {
          out += this.advance();
        }
      }
    }
    this.advance();
    let out = '';
    for (;;) {
      if (this.atEnd() || this.peek() === '\n') throw this.error('unterminated string');
      const char = this.peek();
      if (char === quote) {
        this.advance();
        return out;
      }
      if (quote === '"' && char === '\\') {
        this.advance();
        out += this.parseEscape();
      } else {
        out += this.advance();
      }
    }
  }

  private parseEscape(): string {
    const char = this.advance();
    switch (char) {
      case 'b':
        return '\b';
      case 't':
        return '\t';
      case 'n':
        return '\n';
      case 'f':
        return '\f';
      case 'r':
        return '\r';
      case '"':
        return '"';
      case '\\':
        return '\\';
      case 'u':
        return this.parseUnicode(4);
      case 'U':
        return this.parseUnicode(8);
      default:
        throw this.error(`unknown escape '\\${char}'`);
    }
  }

  private parseUnicode(length: number): string {
    let hex = '';
    for (let at = 0; at < length; at += 1) {
      const char = this.advance();
      if (!/[0-9a-fA-F]/.test(char)) throw this.error('invalid unicode escape');
      hex += char;
    }
    const codePoint = Number.parseInt(hex, 16);
    if (!Number.isFinite(codePoint) || codePoint > 0x10ffff) throw this.error('unicode escape is out of range');
    return String.fromCodePoint(codePoint);
  }

  private parseArray(): TomlValue[] {
    this.expect('[');
    const values: TomlValue[] = [];
    for (;;) {
      this.skipTrivia(true);
      if (this.peek() === ']') {
        this.advance();
        return values;
      }
      if (this.atEnd()) throw this.error('unterminated array');
      values.push(this.parseValue());
      this.skipTrivia(true);
      if (this.peek() === ',') {
        this.advance();
        continue;
      }
      if (this.peek() === ']') {
        this.advance();
        return values;
      }
      throw this.error(`expected ',' or ']' in array, found '${this.peek() || 'end of file'}'`);
    }
  }

  private parseInlineTable(): TomlTable {
    this.expect('{');
    const table: TomlTable = Object.create(null) as TomlTable;
    for (;;) {
      this.skipHorizontal();
      if (this.peek() === '}') {
        this.advance();
        return table;
      }
      const keys = this.parseKeyPath();
      this.skipHorizontal();
      this.expect('=');
      this.skipHorizontal();
      const value = this.parseValue();
      this.assign(table, keys, value);
      this.skipHorizontal();
      if (this.peek() === ',') {
        this.advance();
        continue;
      }
      if (this.peek() === '}') {
        this.advance();
        return table;
      }
      throw this.error(`expected ',' or '}' in inline table, found '${this.peek() || 'end of file'}'`);
    }
  }
}

/** Parses the TOML subset rule packs use, throwing with a line and column on bad input. */
export function parseTomlSubset(text: string): TomlTable {
  return new Parser(text).parse();
}
