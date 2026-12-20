/**
 * YAML with line numbers.
 *
 * The `yaml` package parses a document into a tree whose nodes carry byte
 * offsets, and a `LineCounter` turns an offset into a line. That is the only
 * reason a conclusion in this module can name `manifests/web.yaml:41`, so every
 * value is read through `YamlSource.at()` rather than through `toJSON()`, which
 * would hand back a plain object with no position left in it.
 *
 * Two YAML features move a value away from where it is read, and a deployment
 * file uses both:
 *
 * - an alias (`services.web: *base`) is a reference, so traversal follows it to
 *   the anchored node and reports the anchored line — the line the value is
 *   actually written on;
 * - a merge key (`<<: *defaults`) supplies fields the map does not state itself,
 *   so a missing field is looked up in the merged maps, later keys winning as
 *   YAML specifies.
 *
 * Neither is silently ignored: without this, a service defined through an anchor
 * reads as having no ports, which would report a published service as internal.
 */

import { isAlias, isMap, isScalar, isSeq, LineCounter, type Document, parseAllDocuments } from 'yaml';
import { assertInputSize, MAX_YAML_ALIASES } from '../safety/input-limits.js';

export interface Located {
  value: unknown;
  line: number;
}

/** A key/value pair from a mapping node, with the line of the value. */
export interface LocatedEntry {
  key: string;
  value: unknown;
  line: number;
}

const DEFAULT_LINE = 1;
const MAX_ALIAS_DEPTH = 8;

export class YamlSource {
  private readonly counter = new LineCounter();
  readonly documents: Document.Parsed[] = [];
  readonly error: string | null = null;

  constructor(
    readonly manifest: string,
    readonly text: string
  ) {
    try {
      assertInputSize(text, manifest);
      this.documents = parseAllDocuments(text, { lineCounter: this.counter, prettyErrors: false });
    } catch (error) {
      this.error = error instanceof Error ? error.message : String(error);
    }
  }

  /** The syntax errors the parser recorded for one document. */
  errors(doc: Document.Parsed): string[] {
    return doc.errors.map((error) => error.message);
  }

  /** The value at `path`, with the line its node starts on. */
  at(doc: Document.Parsed, path: Array<string | number>): Located | null {
    let node: unknown = doc.contents;
    for (const key of path) {
      if (typeof key === 'number') {
        const sequence = this.node(node, doc);
        if (!isSeq(sequence)) return null;
        node = sequence.items[key];
      } else {
        node = this.child(node, key, doc);
      }
      if (node === null || node === undefined) return null;
    }
    const resolved = this.node(node, doc);
    return { value: plain(resolved), line: this.lineOf(resolved) };
  }

  /** The string at `path`, or null when the field is absent or not a scalar. */
  string(doc: Document.Parsed, path: Array<string | number>): Located | null {
    const found = this.at(doc, path);
    if (!found) return null;
    if (typeof found.value !== 'string' && typeof found.value !== 'number') return null;
    return { value: String(found.value), line: found.line };
  }

  /** The boolean at `path`. Accepts the string forms Kubernetes tolerates. */
  boolean(doc: Document.Parsed, path: Array<string | number>): Located | null {
    const found = this.at(doc, path);
    if (!found) return null;
    if (typeof found.value === 'boolean') return found;
    if (found.value === 'true') return { value: true, line: found.line };
    if (found.value === 'false') return { value: false, line: found.line };
    return null;
  }

  /** The length of the sequence at `path`, 0 when it is absent or not a sequence. */
  length(doc: Document.Parsed, path: Array<string | number>): number {
    const found = this.at(doc, path);
    return Array.isArray(found?.value) ? found.value.length : 0;
  }

  /** Every entry of the mapping at `path`, in source order, with the value's line. */
  entries(doc: Document.Parsed, path: Array<string | number>): LocatedEntry[] {
    let node: unknown = doc.contents;
    for (const key of path) {
      if (typeof key === 'number') {
        const sequence = this.node(node, doc);
        if (!isSeq(sequence)) return [];
        node = sequence.items[key];
      } else {
        node = this.child(node, key, doc);
      }
      if (node === null || node === undefined) return [];
    }

    const mapping = this.node(node, doc);
    if (!isMap(mapping)) return [];

    // Merged fields are part of the map: `environment: { <<: *creds }` carries
    // every credential in `*creds`, and a pod's labels may come from a merge.
    // YAML gives the map's own keys precedence, and an earlier merge source
    // precedence over a later one.
    const merged = new Map<string, LocatedEntry>();
    this.collectMerged(mapping, doc, merged, 0);
    for (const [pairKey, pairValue] of mappingPairs(mapping)) {
      if (pairKey === '<<') continue;
      const resolved = this.node(pairValue, doc);
      merged.set(pairKey, { key: pairKey, value: plain(resolved), line: this.lineOf(resolved) });
    }
    return [...merged.values()];
  }

  /** Fields the map merges in with `<<`, earlier sources winning, recursively. */
  private collectMerged(
    mapping: unknown,
    doc: Document.Parsed,
    into: Map<string, LocatedEntry>,
    depth: number
  ): void {
    if (!isMap(mapping) || depth > MAX_ALIAS_DEPTH) return;
    for (const [pairKey, pairValue] of mappingPairs(mapping)) {
      if (pairKey !== '<<') continue;
      const source = this.node(pairValue, doc);
      const sources = isSeq(source) ? source.items : [source];
      for (const item of sources) {
        const merged = this.node(item, doc);
        if (!isMap(merged)) continue;
        // A source's own keys beat what that source merges in itself.
        for (const [key, value] of mappingPairs(merged)) {
          if (key === '<<' || into.has(key)) continue;
          const resolved = this.node(value, doc);
          into.set(key, { key, value: plain(resolved), line: this.lineOf(resolved) });
        }
        this.collectMerged(merged, doc, into, depth + 1);
      }
    }
  }

  /** Follow an alias to the node it points at. */
  private node(node: unknown, doc: Document.Parsed, depth = 0): unknown {
    if (!isAlias(node) || depth > MAX_ALIAS_DEPTH) return node;
    return this.node(node.resolve(doc), doc, depth + 1);
  }

  /** A map's field, falling back to the maps it merges with `<<`. */
  private child(node: unknown, key: string, doc: Document.Parsed): unknown {
    const mapping = this.node(node, doc);
    if (!isMap(mapping)) return undefined;
    const direct = mapping.get(key, true);
    if (direct !== undefined) return direct;
    // A numeric key such as a port in `portLevelMtls: {8080: …}` is stored as a
    // number, and a string lookup does not find it.
    if (/^\d+$/.test(key)) {
      const numeric = mapping.get(Number(key), true);
      if (numeric !== undefined) return numeric;
    }

    const lookup = (source: unknown): unknown => {
      if (!isMap(source)) return undefined;
      const found = source.get(key, true);
      if (found !== undefined) return found;
      if (!/^\d+$/.test(key)) return undefined;
      return source.get(Number(key), true);
    };

    for (const [pairKey, pairValue] of mappingPairs(mapping)) {
      if (pairKey !== '<<') continue;
      const merged = this.node(pairValue, doc);
      if (isMap(merged)) {
        const found = lookup(merged);
        if (found !== undefined) return found;
      } else if (isSeq(merged)) {
        for (const item of merged.items) {
          const found = lookup(this.node(item, doc));
          if (found !== undefined) return found;
        }
      }
    }
    return undefined;
  }

  private lineOf(node: unknown): number {
    const range = (node as { range?: [number, number, number] } | null)?.range;
    if (!range) return DEFAULT_LINE;
    return this.counter.linePos(range[0]).line;
  }
}

/** Key/value pairs of a mapping node, in source order. */
function* mappingPairs(mapping: unknown): Generator<[string, unknown]> {
  if (!isMap(mapping)) return;
  for (const item of mapping.items) {
    const key = isScalar(item.key) ? String(item.key.value) : String(plain(item.key));
    yield [key, item.value];
  }
}

/** A node as plain data. A node that cannot be converted keeps its raw form. */
function plain(node: unknown): unknown {
  const convert = (node as { toJSON?: (options?: { maxAliasCount?: number }) => unknown } | null)?.toJSON;
  if (typeof convert === 'function') {
    try {
      return convert.call(node, { maxAliasCount: MAX_YAML_ALIASES });
    } catch {
      return undefined;
    }
  }
  return node;
}

/** A value rendered for an evidence line: short, single-line, never JSON-quoted noise. */
export function render(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) return value.map(render).join(', ');
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}
