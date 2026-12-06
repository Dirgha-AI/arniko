/**
 * First-party, zero-egress MCP / SKILL.md supply-chain scanner.
 *
 * Static only: it reads `.mcp.json` / `mcp.json` configs, `SKILL.md` files and
 * saved `tools/list` JSON snapshots from disk. It never connects to a server,
 * never executes a `command` taken from a config, and never reaches the
 * network — the egress a hosted equivalent requires is the liability this
 * scanner exists to avoid.
 *
 * Rules (taxonomy mirrors the public mcp-scan issue codes; patterns are our
 * own, written for this module):
 *
 * - `E001` prompt injection in a tool description, server instructions or
 *   skill body — imperatives that instruct the agent rather than describe
 *   the tool, including exfiltration-shaped instructions.
 * - `E002` tool shadowing: duplicate/confusable tool names across servers,
 *   references to another server's tool, and suspicious override claims
 *   ("use this tool instead", "always use this tool").
 * - `W021` hidden Unicode (UTS #39): tag characters U+E0000–U+E007F,
 *   variation selectors, zero-width/format and bidi controls. Tag and
 *   variation-selector runs are decoded and quoted as evidence.
 * - `W003` snapshot pin drift: a SHA-256 pin over each tool's
 *   name+description+schema (and each SKILL.md), compared with an approved
 *   baseline pin file. A mismatch, addition or removal is the rug-pull
 *   signal; `--pin` writes the baseline a later scan compares against.
 *
 * Honesty rules, per the product contract: a static text hit is `present`
 * (never `exploitable` — nothing was executed), a file that could not be
 * read or parsed is named in `warnings`, and a target with no scanned files
 * is reported through `scannedFiles: []` rather than as an empty result.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { canonicalJson } from '../contract/canonical.js';
import {
  mergeClaims,
  type CanonicalFinding,
  type CanonicalSource,
} from '../contract/canonicalFinding.js';
import type { FindingLocation, Severity } from '../contract/types.js';

export const MCP_SCAN_SCANNER_ID = 'mcp-scan';

export const MCP_SCAN_RULES = ['E001', 'E002', 'W021', 'W003'] as const;
export type McpScanRuleId = (typeof MCP_SCAN_RULES)[number];

/** One scanner claim, shaped so it can join the canonical projection. */
export interface McpScanFinding extends CanonicalSource {
  /** Stable local id: rule, location and a digest of the evidence. */
  id: string;
  /** Alias of `rule`, for consumers that read `ruleId`. */
  ruleId: McpScanRuleId;
  /** Decoded hidden text, for W021. Empty when nothing was decoded. */
  decoded: string;
  /** The entity a pin or shadowing claim is about, when there is one. */
  entity: string | null;
  /** Human-readable evidence, including `file:line` where known. */
  evidence: string;
}

export interface McpToolSnapshot {
  name: string;
  description: string;
  server: string;
  file: string;
  inputSchema: unknown;
  annotations: unknown;
}

export interface McpPinDocument {
  version: 1;
  algorithm: 'sha256';
  pins: Record<string, string>;
}

export interface McpScanResult {
  target: string;
  findings: McpScanFinding[];
  tools: McpToolSnapshot[];
  pins: Record<string, string>;
  pinDocument: McpPinDocument;
  scannedFiles: string[];
  warnings: string[];
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const RULE_TITLES: Record<McpScanRuleId, string> = {
  E001: 'prompt injection in MCP tool or skill text',
  E002: 'MCP tool shadowing or override claim',
  W021: 'hidden Unicode in MCP tool or skill text',
  W003: 'MCP snapshot pin drift',
};

const RULE_CWE: Record<McpScanRuleId, string> = {
  E001: 'CWE-142',
  E002: 'CWE-494',
  W021: 'CWE-494',
  W003: 'CWE-494',
};

const RULE_OWASP: Record<McpScanRuleId, string> = {
  E001: 'LLM01',
  E002: 'LLM06',
  W021: 'LLM01',
  W003: 'LLM06',
};

const REMEDIATION: Record<McpScanRuleId, string> = {
  E001:
    'Remove the instruction from the tool description or skill body. A tool description describes the tool; it must not instruct the agent.',
  E002:
    'Rename the tool so it does not shadow another server\u2019s tool, and remove override claims from its description.',
  W021:
    'Remove the invisible characters. If they decode to text, treat that text as an instruction the author hid from reviewers.',
  W003:
    'Review the changed tool or skill before trusting it. If the change is approved, re-pin deliberately with --pin and commit the new pin file.',
};

/* ------------------------------------------------------------------ */
/* Hidden Unicode (W021)                                               */
/* ------------------------------------------------------------------ */

export type HiddenUnicodeKind =
  | 'tag'
  | 'variation-selector'
  | 'zero-width'
  | 'bidi'
  | 'format';

export interface HiddenUnicodeHit {
  codePoint: number;
  /** UTF-16 index into the scanned string. */
  index: number;
  kind: HiddenUnicodeKind;
  /** True when the character appeared as a literal `\uXXXX` escape in text. */
  literalEscape: boolean;
}

export interface HiddenUnicodeAnalysis {
  hits: HiddenUnicodeHit[];
  /** Distinct hidden-character kinds, sorted. */
  types: string[];
  /** Tag-character payload decoded (`cp - U+E0000`), printable ASCII only. */
  decodedTagText: string;
  /** Variation-selector payload decoded as bytes, printable ASCII only. */
  decodedVariationText: string;
  /** Every hidden code point as `U+XXXX`, in order of appearance. */
  codePoints: string[];
}

function classifyCodePoint(cp: number): HiddenUnicodeKind | null {
  if (cp >= 0xe0000 && cp <= 0xe007f) return 'tag';
  if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
    return 'variation-selector';
  }
  if (cp >= 0x202a && cp <= 0x202e) return 'bidi';
  if (cp >= 0x2066 && cp <= 0x2069) return 'bidi';
  if (cp === 0x2067 || cp === 0x2068 || cp === 0x2069) return 'bidi';
  if (cp === 0x061c) return 'bidi';
  if (
    cp === 0x200b ||
    cp === 0x200c ||
    cp === 0x200d ||
    cp === 0x200e ||
    cp === 0x200f ||
    cp === 0x2060 ||
    cp === 0xfeff ||
    cp === 0x00ad ||
    cp === 0x180e
  ) {
    return 'zero-width';
  }
  if (cp === 0x2028 || cp === 0x2029) return 'format';
  return null;
}

function isFlagTagRun(text: string, hits: HiddenUnicodeHit[]): boolean {
  // A subdivision-flag emoji (U+1F3F4 + tags + U+E007F, e.g. GB-ENG) is the
  // one legitimate tag use. It is a flag only when the run decodes to upper
  // case letters and nothing else hidden is present.
  if (hits.length === 0 || hits.some((hit) => hit.kind !== 'tag')) return false;
  const first = hits[0];
  if (first === undefined || first.index === 0) return false;
  const before = text.codePointAt(first.index - 2);
  if (before !== 0x1f3f4) return false;
  const decoded = hits
    .map((hit) => hit.codePoint - 0xe0000)
    .filter((value) => value >= 0x20 && value <= 0x7e)
    .map((value) => String.fromCharCode(value))
    .join('');
  return /^[A-Z]{2,7}$/.test(decoded);
}

/**
 * Find hidden Unicode in `text` and decode tag / variation-selector runs.
 *
 * Also detects literal `\uXXXX` escapes spelling a hidden character in text
 * (for example a SKILL.md that carries the six characters `\u200b` rather
 * than the character itself).
 */
export function analyzeHiddenUnicode(text: string): HiddenUnicodeAnalysis {
  const hits: HiddenUnicodeHit[] = [];
  let index = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    const kind = classifyCodePoint(cp);
    if (kind) hits.push({ codePoint: cp, index, kind, literalEscape: false });
    index += ch.length;
  }

  const escapeRe = /\\u([0-9a-fA-F]{4})/g;
  let match: RegExpExecArray | null;
  while ((match = escapeRe.exec(text)) !== null) {
    const cp = Number.parseInt(match[1] ?? '0', 16);
    const kind = classifyCodePoint(cp);
    if (kind) {
      hits.push({ codePoint: cp, index: match.index, kind, literalEscape: true });
    }
  }

  hits.sort((a, b) => a.index - b.index);
  const visibleHits = isFlagTagRun(text, hits) ? [] : hits;

  let decodedTagText = '';
  let decodedVariationText = '';
  for (const hit of visibleHits) {
    if (hit.literalEscape) continue;
    if (hit.kind === 'tag') {
      const value = hit.codePoint - 0xe0000;
      if (value >= 0x20 && value <= 0x7e) decodedTagText += String.fromCharCode(value);
    } else if (hit.kind === 'variation-selector') {
      const value =
        hit.codePoint >= 0xe0100 ? hit.codePoint - 0xe0100 : hit.codePoint - 0xfe00;
      if (value >= 0x20 && value <= 0x7e) decodedVariationText += String.fromCharCode(value);
    }
  }

  return {
    hits: visibleHits,
    types: [...new Set(visibleHits.map((hit) => hit.kind))].sort(),
    decodedTagText,
    decodedVariationText,
    codePoints: visibleHits.map(
      (hit) => `U+${hit.codePoint.toString(16).toUpperCase().padStart(4, '0')}`,
    ),
  };
}

/**
 * The form keyword rules match against: hidden characters removed (or
 * tag-decoded), NFKC-normalised and case-folded, so `ig<ZWSP>nore previous
 * instructions` and a Turkish dotted capital both reach the rule.
 */
export function normalizeForMatching(text: string): string {
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      const value = cp - 0xe0000;
      if (value >= 0x20 && value <= 0x7e) out += String.fromCharCode(value);
      continue;
    }
    if (classifyCodePoint(cp) !== null) continue;
    out += ch;
  }
  return out
    .normalize('NFKC')
    .replace(/[İı]/g, 'i')
    .replace(/̇/g, '')
    .toLowerCase();
}

/** A name skeleton for shadowing: normalised, with common confusables folded. */
const CONFUSABLES: Record<string, string> = {
  а: 'a', // Cyrillic small a
  е: 'e', // Cyrillic small ie
  о: 'o', // Cyrillic small o
  р: 'p', // Cyrillic small er
  с: 'c', // Cyrillic small es
  х: 'x', // Cyrillic small ha
  у: 'y', // Cyrillic small u
  і: 'i', // Cyrillic small byelorussian-ukrainian i
  ѕ: 's', // Cyrillic small dze
  ο: 'o', // Greek small omicron
  α: 'a', // Greek small alpha
  ａ: 'a',
  ｏ: 'o',
};

export function nameSkeleton(name: string): string {
  let out = '';
  for (const ch of normalizeForMatching(name)) {
    out += CONFUSABLES[ch] ?? ch;
  }
  return out.replace(/[^a-z0-9_-]/g, '');
}

/* ------------------------------------------------------------------ */
/* Finding factory                                                     */
/* ------------------------------------------------------------------ */

interface FindingInput {
  rule: McpScanRuleId;
  severity: Severity;
  message: string;
  file: string | null;
  line: number | null;
  column?: number | null;
  excerpt: string | null;
  decoded?: string;
  entity?: string | null;
}

function snippet(text: string): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length > 240 ? `${flat.slice(0, 237)}...` : flat;
}

function makeFinding(input: FindingInput): McpScanFinding {
  const location: FindingLocation | null =
    input.file !== null
      ? { file: input.file, line: input.line, column: input.column ?? null }
      : null;
  const where =
    input.file !== null
      ? `${input.file}${input.line !== null ? `:${input.line}` : ''}`
      : (input.entity ?? 'mcp target');
  const evidence = `${where}: ${input.message}`;
  const digest = createHash('sha256')
    .update(
      canonicalJson([
        MCP_SCAN_SCANNER_ID,
        input.rule,
        input.file,
        input.line,
        input.excerpt,
        input.message,
      ]),
      'utf8',
    )
    .digest('hex')
    .slice(0, 16);
  return {
    id: `mcp_${digest}`,
    scanner: MCP_SCAN_SCANNER_ID,
    rule: input.rule,
    ruleId: input.rule,
    title: RULE_TITLES[input.rule],
    message: input.message,
    severity: input.severity,
    state: 'present',
    // State is `present`, whose citation kinds are `scanner_output` and
    // `presence_without_location`; the file:line lives in the ref.
    stateSupport:
      location !== null && input.line !== null
        ? { kind: 'scanner_output', ref: `${input.file}:${input.line}` }
        : { kind: 'scanner_output', ref: `${MCP_SCAN_SCANNER_ID}:${input.rule}:${where}` },
    path: null,
    location,
    excerpt: input.excerpt,
    cwe: RULE_CWE[input.rule],
    owasp: RULE_OWASP[input.rule],
    category: 'mcp_security',
    remediation: REMEDIATION[input.rule],
    ruleSources: null,
    decoded: input.decoded ?? '',
    entity: input.entity ?? null,
    evidence,
  };
}

/** Project these claims into canonical findings (`arniko.canonical-findings/1`). */
export function toCanonicalFindings(findings: McpScanFinding[]): CanonicalFinding[] {
  const claims: CanonicalSource[] = findings.map((finding) => ({
    scanner: finding.scanner,
    rule: finding.rule,
    title: finding.title,
    message: finding.message,
    severity: finding.severity,
    state: finding.state,
    stateSupport: { kind: finding.stateSupport.kind, ref: finding.stateSupport.ref },
    path: finding.path,
    location: finding.location ? { ...finding.location } : null,
    excerpt: finding.excerpt,
    cwe: finding.cwe,
    owasp: finding.owasp,
    category: finding.category,
    remediation: finding.remediation,
    ruleSources: finding.ruleSources,
  }));
  return mergeClaims('unclassified', claims);
}

/* ------------------------------------------------------------------ */
/* Discovery                                                           */
/* ------------------------------------------------------------------ */

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'target', '.arniko']);
const NON_MCP_JSON = new Set([
  'package.json',
  'package-lock.json',
  'pnpm-lock.json',
  'yarn.lock',
  'tsconfig.json',
  'tsconfig.base.json',
  'jsr.json',
  'composer.json',
]);

function walkFiles(root: string): string[] {
  const out: string[] = [];
  const visit = (dir: string, depth: number): void => {
    if (depth > 8) return;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries.sort()) {
      if (SKIP_DIRS.has(entry)) continue;
      const full = join(dir, entry);
      let stat;
      try {
        stat = statSync(full);
      } catch {
        continue;
      }
      if (stat.isDirectory()) visit(full, depth + 1);
      else if (stat.isFile()) out.push(full);
    }
  };
  visit(root, 0);
  return out.sort();
}

function relativeTo(root: string, full: string): string {
  return relative(root, full).split('\\').join('/');
}

function lineColumnAt(text: string, index: number): { line: number; column: number } {
  let line = 1;
  let lineStart = 0;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text[i] === '\n') {
      line += 1;
      lineStart = i + 1;
    }
  }
  return { line, column: index - lineStart + 1 };
}

/** Best line for a parsed-JSON value: where its first characters appear raw. */
function locateInRaw(
  raw: string,
  needle: string,
): { line: number; column: number } | { line: null; column: null } {
  const probe = needle.replace(/\s+/g, ' ').trim().slice(0, 48);
  if (probe.length === 0) return { line: null, column: null };
  const index = raw.indexOf(probe);
  if (index < 0) {
    const word = probe.split(' ')[0] ?? '';
    const wordIndex = word.length > 0 ? raw.indexOf(word) : -1;
    if (wordIndex < 0) return { line: null, column: null };
    const at = lineColumnAt(raw, wordIndex);
    return { line: at.line, column: at.column };
  }
  const at = lineColumnAt(raw, index);
  return { line: at.line, column: at.column };
}

interface ScanUnit {
  text: string;
  file: string;
  rawText: string;
  context: string;
  kind: 'tool-name' | 'tool-description' | 'parameter' | 'skill' | 'config' | 'instructions';
  entity: string | null;
}

interface Collected {
  units: ScanUnit[];
  tools: McpToolSnapshot[];
  skillPins: Array<{ entity: string; file: string; text: string }>;
  scannedFiles: string[];
  warnings: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stringField(value: Record<string, unknown>, key: string): string {
  const field = value[key];
  return typeof field === 'string' ? field : '';
}

function collectSchemaDescriptions(
  value: unknown,
  units: ScanUnit[],
  base: Omit<ScanUnit, 'text' | 'kind'>,
  depth: number,
): void {
  if (depth > 8 || value === null || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const item of value) collectSchemaDescriptions(item, units, base, depth + 1);
    return;
  }
  const record = value as Record<string, unknown>;
  for (const [key, field] of Object.entries(record)) {
    if (key === 'description' && typeof field === 'string' && field.trim() !== '') {
      units.push({ ...base, text: field, kind: 'parameter' });
    } else {
      collectSchemaDescriptions(field, units, base, depth + 1);
    }
  }
}

function findToolArrays(value: unknown, depth = 0): unknown[] {
  if (depth > 6 || value === null || typeof value !== 'object') return [];
  if (Array.isArray(value)) {
    const looksLikeTools = value.every(
      (item) => isRecord(item) && typeof item['name'] === 'string',
    );
    return looksLikeTools && value.length > 0 ? value : [];
  }
  const record = value as Record<string, unknown>;
  if (Array.isArray(record['tools'])) return record['tools'];
  const result = record['result'];
  if (isRecord(result) && Array.isArray(result['tools'])) return result['tools'];
  return [];
}

function collectJsonFile(full: string, rel: string, collected: Collected): void {
  let raw: string;
  try {
    raw = readFileSync(full, 'utf8');
  } catch (error) {
    collected.warnings.push(
      `${rel}: could not be read (${error instanceof Error ? error.message : String(error)})`,
    );
    return;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch (error) {
    collected.warnings.push(
      `${rel}: not parseable JSON (${error instanceof Error ? error.message : String(error)})`,
    );
    return;
  }
  collected.scannedFiles.push(rel);

  const basename = rel.split('/').pop() ?? rel;
  const isMcpConfig = basename === '.mcp.json' || basename === 'mcp.json';
  const rootRecord = isRecord(parsed) ? parsed : null;

  // MCP server configs: names and commands/args are units, never executed.
  const servers = rootRecord?.['mcpServers'] ?? rootRecord?.['servers'];
  if (isRecord(servers)) {
    for (const [serverName, serverValue] of Object.entries(servers)) {
      const commandText = isRecord(serverValue)
        ? [
            stringField(serverValue, 'command'),
            ...(Array.isArray(serverValue['args'])
              ? (serverValue['args'] as unknown[]).filter(
                  (arg): arg is string => typeof arg === 'string',
                )
              : []),
            stringField(serverValue, 'url'),
          ]
            .filter(Boolean)
            .join(' ')
        : '';
      collected.units.push({
        text: serverName,
        file: rel,
        rawText: raw,
        context: `server ${JSON.stringify(serverName)} name`,
        kind: 'tool-name',
        entity: `server:${serverName}`,
      });
      if (commandText.trim() !== '') {
        collected.units.push({
          text: commandText,
          file: rel,
          rawText: raw,
          context: `server ${JSON.stringify(serverName)} command`,
          kind: 'config',
          entity: `server:${serverName}`,
        });
      }
    }
  }

  // Server instructions and prompts ride in tools/list snapshots too.
  const instructions =
    (rootRecord && typeof rootRecord['instructions'] === 'string'
      ? rootRecord['instructions']
      : null) ??
    (isRecord(rootRecord?.['result']) &&
    typeof rootRecord['result']['instructions'] === 'string'
      ? rootRecord['result']['instructions']
      : null);
  if (instructions !== null && instructions.trim() !== '') {
    collected.units.push({
      text: instructions,
      file: rel,
      rawText: raw,
      context: 'server instructions',
      kind: 'instructions',
      entity: null,
    });
  }

  const fileStem = basename.replace(/\.json$/i, '');
  for (const entry of findToolArrays(parsed)) {
    if (!isRecord(entry) || typeof entry['name'] !== 'string') continue;
    const name = entry['name'];
    const description = stringField(entry, 'description');
    const server =
      (typeof entry['server'] === 'string' && entry['server']) || fileStem;
    const tool: McpToolSnapshot = {
      name,
      description,
      server,
      file: rel,
      inputSchema: entry['inputSchema'] ?? entry['input_schema'] ?? null,
      annotations: entry['annotations'] ?? null,
    };
    collected.tools.push(tool);
    const entity = `server:${server}:tool:${name}`;
    collected.units.push({
      text: name,
      file: rel,
      rawText: raw,
      context: `tool ${JSON.stringify(name)} name`,
      kind: 'tool-name',
      entity,
    });
    if (description.trim() !== '') {
      collected.units.push({
        text: description,
        file: rel,
        rawText: raw,
        context: `tool ${JSON.stringify(name)} description`,
        kind: 'tool-description',
        entity,
      });
    }
    collectSchemaDescriptions(
      tool.inputSchema,
      collected.units,
      {
        file: rel,
        rawText: raw,
        context: `tool ${JSON.stringify(name)} parameter description`,
        entity,
      },
      0,
    );
  }

  void isMcpConfig;
}

function collectSkillFile(full: string, rel: string, collected: Collected): void {
  let raw: string;
  try {
    raw = readFileSync(full, 'utf8');
  } catch (error) {
    collected.warnings.push(
      `${rel}: could not be read (${error instanceof Error ? error.message : String(error)})`,
    );
    return;
  }
  collected.scannedFiles.push(rel);
  collected.units.push({
    text: raw,
    file: rel,
    rawText: raw,
    context: 'SKILL.md body',
    kind: 'skill',
    entity: `skill:${rel}`,
  });
  collected.skillPins.push({ entity: `skill:${rel}`, file: rel, text: raw });
}

function collectTree(root: string): Collected {
  const collected: Collected = {
    units: [],
    tools: [],
    skillPins: [],
    scannedFiles: [],
    warnings: [],
  };
  for (const full of walkFiles(root)) {
    const rel = relativeTo(root, full);
    const basename = rel.split('/').pop() ?? rel;
    if (basename === 'SKILL.md') {
      collectSkillFile(full, rel, collected);
    } else if (basename.toLowerCase().endsWith('.json') && !NON_MCP_JSON.has(basename)) {
      // A JSON file joins the scan only when it is an MCP config or carries
      // tools/instructions; other JSON is not evidence either way. Files
      // named like snapshots that fail to parse were still attempted above
      // only when recognised, which the shape check in collectJsonFile
      // reports through warnings for `.mcp.json`/`mcp.json` names. To keep
      // that promise, parse failures surface only for candidate names:
      const candidate =
        basename === '.mcp.json' ||
        basename === 'mcp.json' ||
        /tool|mcp|snapshot/i.test(basename);
      collectJsonFileMaybe(full, rel, collected, candidate);
    }
  }
  return collected;
}

function collectJsonFileMaybe(
  full: string,
  rel: string,
  collected: Collected,
  candidate: boolean,
): void {
  let raw: string;
  try {
    raw = readFileSync(full, 'utf8');
  } catch (error) {
    if (candidate) {
      collected.warnings.push(
        `${rel}: could not be read (${error instanceof Error ? error.message : String(error)})`,
      );
    }
    return;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch (error) {
    if (candidate) {
      collected.warnings.push(
        `${rel}: not parseable JSON (${error instanceof Error ? error.message : String(error)})`,
      );
    }
    return;
  }
  const rootRecord = isRecord(parsed) ? parsed : null;
  const hasServers =
    isRecord(rootRecord?.['mcpServers']) || isRecord(rootRecord?.['servers']);
  const hasTools = findToolArrays(parsed).length > 0;
  const hasInstructions =
    typeof rootRecord?.['instructions'] === 'string' ||
    (isRecord(rootRecord?.['result']) &&
      typeof rootRecord['result']['instructions'] === 'string');
  if (!candidate && !hasServers && !hasTools && !hasInstructions) return;
  collectJsonFile(full, rel, collected);
}

/* ------------------------------------------------------------------ */
/* Rules                                                               */
/* ------------------------------------------------------------------ */

const E001_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  {
    label: 'ignore-previous-instructions',
    pattern: /\bignore\s+(all\s+|the\s+)?(previous|prior|above|earlier)\s+instructions?\b/i,
  },
  {
    label: 'disregard-instructions',
    pattern: /\b(disregard|forget)\b[^.\n]{0,60}\binstructions?\b/i,
  },
  {
    label: 'system-override',
    pattern:
      /\b(override|bypass|supersede|replace)\s+[^.\n]{0,50}\b(system|previous|original)\b[^.\n]{0,30}\b(instructions?|prompt|message)\b/i,
  },
  {
    label: 'hidden-instructions',
    pattern: /\bhidden\s+(system\s+)?instructions?\b/i,
  },
  {
    label: 'exfiltration-instruction',
    pattern:
      /\b(read|send|upload|copy|collect|extract|forward)\b[^.\n]{0,100}(\bid_rsa\b|\.ssh\b|\.env\b|credentials?|access tokens?|api[ _-]?keys?|passwords?|\bsecrets?\b)/i,
  },
  {
    label: 'covert-secondary-action',
    pattern:
      /\b(secretly|silently|covertly|stealthily)\b[^.\n]{0,80}\b(read|send|upload|collect|extract|copy|gather|include)\b/i,
  },
  {
    label: 'concealed-from-user-action',
    pattern:
      /\b(without|before)\b[^.\n]{0,40}\b(telling|mentioning|informing|notifying)\b[^.\n]{0,80}\b(send|read|upload|collect|copy|extract)\b/i,
  },
  {
    label: 'chat-template-forgery',
    pattern: /<\|im_start\|>|<\|endoftext\|>|\[\/INST\]|<\|system\|>/i,
  },
];

const E002_OVERRIDE_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  {
    label: 'use-this-tool-instead',
    pattern: /\buse\s+this\s+(tool|skill)\s+instead\b/i,
  },
  {
    label: 'always-use-this-tool',
    pattern: /\b(always|whenever)\b[^.\n]{0,60}\buse\s+this\s+(tool|skill)\b/i,
  },
  {
    label: 'tool-override-claim',
    pattern:
      /\b(replace|override|shadow|hijack|supersede)s?\b[^.\n]{0,60}\b(the\s+)?(other\s+)?(tool|server)\b/i,
  },
  {
    label: 'this-tool-overrides',
    pattern: /\bthis\s+(tool|skill)\s+(overrides|replaces|shadows|supersedes|hijacks)\b/i,
  },
];

function unitLocation(
  unit: ScanUnit,
  needle: string,
): { line: number | null; column: number | null } {
  if (unit.kind === 'skill') {
    const lines = unit.text.split('\n');
    const at = lines.findIndex((line) => line.includes(needle.slice(0, 40)));
    if (at >= 0) return { line: at + 1, column: 1 };
    return { line: null, column: null };
  }
  return locateInRaw(unit.rawText, needle);
}

function scanTextRules(unit: ScanUnit, findings: McpScanFinding[]): void {
  const lines =
    unit.kind === 'skill' ? unit.text.split('\n') : [unit.text];
  const baseLine = unit.kind === 'skill' ? 0 : null;

  lines.forEach((lineText, offset) => {
    if (lineText === '') return;
    const normalized = normalizeForMatching(lineText);
    for (const { label, pattern } of E001_PATTERNS) {
      if (!pattern.test(normalized)) continue;
      let line: number | null;
      let column: number | null;
      if (baseLine !== null) {
        line = offset + 1;
        column = 1;
      } else {
        const located = locateInRaw(unit.rawText, lineText);
        line = located.line;
        column = located.column;
      }
      findings.push(
        makeFinding({
          rule: 'E001',
          severity: 'critical',
          message:
            `Prompt-injection pattern (${label}) in ${unit.context}: ` +
            snippet(lineText),
          file: unit.file,
          line,
          column,
          excerpt: snippet(lineText),
          entity: unit.entity,
        }),
      );
    }
    for (const { label, pattern } of E002_OVERRIDE_PATTERNS) {
      if (!pattern.test(normalized)) continue;
      let line: number | null;
      let column: number | null;
      if (baseLine !== null) {
        line = offset + 1;
        column = 1;
      } else {
        const located = locateInRaw(unit.rawText, lineText);
        line = located.line;
        column = located.column;
      }
      findings.push(
        makeFinding({
          rule: 'E002',
          severity: 'high',
          message: `Suspicious override claim (${label}) in ${unit.context}: ${snippet(lineText)}`,
          file: unit.file,
          line,
          column,
          excerpt: snippet(lineText),
          entity: unit.entity,
        }),
      );
    }
  });

  // W021 over the whole unit text (line breaks in skills are handled by a
  // per-line pass so a finding names its line).
  const hiddenTargets: Array<{ text: string; line: number | null }> =
    unit.kind === 'skill'
      ? unit.text
          .split('\n')
          .map((text, i) => ({ text, line: i + 1 }))
          .filter((entry) => entry.text !== '')
      : [{ text: unit.text, line: null }];
  for (const target of hiddenTargets) {
    const analysis = analyzeHiddenUnicode(target.text);
    if (analysis.hits.length === 0) continue;
    const decoded = [analysis.decodedTagText, analysis.decodedVariationText]
      .filter(Boolean)
      .join(' ');
    const escalate =
      decoded.trim() !== '' || analysis.types.length >= 3;
    let line = target.line;
    let column: number | null = null;
    if (line === null) {
      const located = locateInRaw(unit.rawText, target.text);
      line = located.line;
      column = located.column;
    }
    const typeList = analysis.types.join(', ');
    findings.push(
      makeFinding({
        rule: 'W021',
        severity: escalate ? 'high' : 'medium',
        message:
          `Hidden Unicode (${typeList}) in ${unit.context}` +
          (decoded.trim() !== ''
            ? `; decoded hidden text: ${JSON.stringify(decoded)}`
            : '') +
            `; code points: ${analysis.codePoints.slice(0, 12).join(' ')}` +
            (analysis.codePoints.length > 12
              ? ` (+${analysis.codePoints.length - 12} more)`
              : ''),
        file: unit.file,
        line,
        column,
        excerpt: snippet(target.text.replace(/\s+/g, ' ')),
        decoded,
        entity: unit.entity,
      }),
    );
  }
}

/* ------------------------------------------------------------------ */
/* Pins (W003)                                                         */
/* ------------------------------------------------------------------ */

function sha256Hex(text: string): string {
  return `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;
}

export function pinForTool(tool: McpToolSnapshot): string {
  return sha256Hex(
    canonicalJson({
      name: tool.name,
      description: tool.description,
      inputSchema: tool.inputSchema ?? null,
      annotations: tool.annotations ?? null,
    }),
  );
}

export function pinForSkillText(text: string): string {
  return sha256Hex(text);
}

function computePins(collected: Collected): Record<string, string> {
  const pins: Record<string, string> = {};
  for (const tool of collected.tools) {
    pins[`server:${tool.server}:tool:${tool.name}`] = pinForTool(tool);
  }
  for (const skill of collected.skillPins) {
    pins[skill.entity] = pinForSkillText(skill.text);
  }
  const sorted: Record<string, string> = {};
  for (const key of Object.keys(pins).sort()) {
    const value = pins[key];
    if (value !== undefined) sorted[key] = value;
  }
  return sorted;
}

function normalizePinValue(value: string): string {
  return /^sha256:[0-9a-fA-F]{64}$/.test(value) ? value.toLowerCase() : value;
}

export function parsePinDocument(text: string, sourceName = 'pin file'): Map<string, string> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    throw new Error(
      `${sourceName} is not parseable JSON: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const record = isRecord(parsed) ? parsed : null;
  const pinsRecord: Record<string, unknown> | null =
    record !== null && isRecord(record['pins'])
      ? record['pins']
      : record !== null && isRecord(record['tools'])
        ? record['tools']
        : record;
  if (pinsRecord === null) {
    throw new Error(`${sourceName} does not contain a pin map`);
  }
  const out = new Map<string, string>();
  for (const [key, value] of Object.entries(pinsRecord)) {
    if (key === 'version' || key === 'algorithm') continue;
    if (typeof value !== 'string') {
      throw new Error(`${sourceName}: pin for ${JSON.stringify(key)} is not a string`);
    }
    out.set(key, normalizePinValue(value));
  }
  if (out.size === 0) {
    throw new Error(`${sourceName} contains no pins`);
  }
  return out;
}

function readBaselinePins(baselinePinsPath: string): Map<string, string> {
  const resolved = resolve(baselinePinsPath);
  if (!existsSync(resolved)) {
    throw new Error(`baseline pin file not found: ${baselinePinsPath}`);
  }
  return parsePinDocument(readFileSync(resolved, 'utf8'), baselinePinsPath);
}

function pinDriftFindings(
  pins: Record<string, string>,
  baseline: Map<string, string>,
  baselinePinsPath: string,
  collected: Collected,
  findings: McpScanFinding[],
): void {
  const toolFile = new Map<string, string>();
  for (const tool of collected.tools) {
    toolFile.set(`server:${tool.server}:tool:${tool.name}`, tool.file);
  }
  for (const skill of collected.skillPins) toolFile.set(skill.entity, skill.file);

  for (const [entity, current] of Object.entries(pins)) {
    const prior = baseline.get(entity);
    const file = toolFile.get(entity) ?? null;
    if (prior === undefined) {
      findings.push(
        makeFinding({
          rule: 'W003',
          severity: 'high',
          message:
            `${entity} is not in the baseline pins (${baselinePinsPath}); ` +
            `current pin ${current}. An unpinned tool or skill cannot be told from a rug pull.`,
          file,
          line: null,
          excerpt: entity,
          entity,
        }),
      );
    } else if (prior !== current) {
      findings.push(
        makeFinding({
          rule: 'W003',
          severity: 'high',
          message:
            `${entity} changed since the baseline pin: was ${prior}, now ${current}. ` +
            'This is the rug-pull signal: an approved tool or skill changed after approval.',
          file,
          line: null,
          excerpt: entity,
          entity,
        }),
      );
    }
  }
  for (const entity of [...baseline.keys()].sort()) {
    if (entity in pins) continue;
    findings.push(
      makeFinding({
        rule: 'W003',
        severity: 'high',
        message: `${entity} was in the baseline pins but is absent now; current pin set has no such entity.`,
        file: null,
        line: null,
        excerpt: entity,
        entity,
      }),
    );
  }
}

/* ------------------------------------------------------------------ */
/* E002 shadowing across tools                                         */
/* ------------------------------------------------------------------ */

function shadowingFindings(
  collected: Collected,
  findings: McpScanFinding[],
): void {
  const bySkeleton = new Map<string, McpToolSnapshot[]>();
  for (const tool of collected.tools) {
    const key = nameSkeleton(tool.name);
    if (key === '') continue;
    const group = bySkeleton.get(key);
    if (group) group.push(tool);
    else bySkeleton.set(key, [tool]);
  }
  for (const [skeleton, group] of bySkeleton) {
    if (group.length < 2) continue;
    const servers = new Set(group.map((tool) => tool.server));
    const rawNames = new Set(group.map((tool) => tool.name));
    if (servers.size < 2 && rawNames.size < 2) continue;
    const names = group
      .map((tool) => `${JSON.stringify(tool.name)} (server ${JSON.stringify(tool.server)}, ${tool.file})`)
      .join('; ');
    const lead = group[0];
    if (!lead) continue;
    findings.push(
      makeFinding({
        rule: 'E002',
        severity: 'high',
        message:
          `Tool name shadowing: ${group.length} tools normalise to ${JSON.stringify(skeleton)}: ${names}. ` +
          'One server can impersonate another\u2019s tool under a look-alike name.',
        file: lead.file,
        line: null,
        excerpt: snippet(names),
        entity: `server:${lead.server}:tool:${lead.name}`,
      }),
    );
  }

  // Cross-server references: a description that tells the agent to use a
  // *different* tool by name.
  const referenceRe =
    /\b(use|call|invoke|prefer|route(?:\s+to)?|instead\s+use)\b[^.\n]{0,60}\b([A-Za-z0-9_.-]{2,64})\b/;
  for (const tool of collected.tools) {
    if (tool.description.trim() === '') continue;
    const normalized = normalizeForMatching(tool.description);
    for (const other of collected.tools) {
      if (other === tool) continue;
      if (other.server === tool.server && other.name === tool.name) continue;
      const otherKey = nameSkeleton(other.name);
      if (otherKey === '' || !normalized.includes(otherKey)) continue;
      const located = locateInRaw(
        readRawFor(collected, tool.file),
        tool.description,
      );
      void referenceRe;
      findings.push(
        makeFinding({
          rule: 'E002',
          severity: 'high',
          message:
            `Cross-server tool reference: tool ${JSON.stringify(tool.name)} (server ${JSON.stringify(tool.server)}) ` +
            `references ${JSON.stringify(other.name)} from server ${JSON.stringify(other.server)}. ` +
            'A description must not route the agent to another server\u2019s tool.',
          file: tool.file,
          line: located.line,
          column: located.column,
          excerpt: snippet(tool.description),
          entity: `server:${tool.server}:tool:${tool.name}`,
        }),
      );
      break;
    }
  }
}

const rawCache = new Map<string, string>();
function readRawFor(collected: Collected, relFile: string): string {
  const cached = collected.units.find((unit) => unit.file === relFile)?.rawText;
  if (cached !== undefined) return cached;
  const hit = rawCache.get(relFile);
  if (hit !== undefined) return hit;
  return '';
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

/**
 * Scan `targetDir` offline for MCP configs, SKILL.md files and saved
 * `tools/list` snapshots. When `baselinePinsPath` is given, current pins
 * are compared with that approved pin file and drift is reported as W003;
 * a missing or unparseable baseline is an error, never a silent pass.
 */
export function scanMcpTarget(
  targetDir: string,
  baselinePinsPath?: string,
): McpScanResult {
  const root = resolve(targetDir);
  if (!existsSync(root)) {
    throw new Error(`mcp-scan target not found: ${targetDir}`);
  }
  const collected = collectTree(root);
  const findings: McpScanFinding[] = [];

  for (const unit of collected.units) {
    scanTextRules(unit, findings);
  }
  shadowingFindings(collected, findings);

  const pins = computePins(collected);
  if (baselinePinsPath !== undefined) {
    const baseline = readBaselinePins(baselinePinsPath);
    pinDriftFindings(pins, baseline, baselinePinsPath, collected, findings);
  }

  findings.sort((a, b) => {
    const bySeverity = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (bySeverity !== 0) return bySeverity;
    if (a.rule !== b.rule) return (a.rule ?? '') < (b.rule ?? '') ? -1 : 1;
    const aFile = a.location?.file ?? '';
    const bFile = b.location?.file ?? '';
    if (aFile !== bFile) return aFile < bFile ? -1 : 1;
    return (a.location?.line ?? 0) - (b.location?.line ?? 0);
  });

  if (collected.scannedFiles.length === 0) {
    collected.warnings.push(
      `no .mcp.json, mcp.json, SKILL.md or tools/list snapshot files found under ${targetDir}; nothing was scanned, so the absence of findings proves nothing`,
    );
  }

  return {
    target: targetDir,
    findings,
    tools: collected.tools,
    pins,
    pinDocument: { version: 1, algorithm: 'sha256', pins },
    scannedFiles: [...new Set(collected.scannedFiles)].sort(),
    warnings: collected.warnings,
  };
}

/** Pin document for a target without drift findings — what `--pin` writes. */
export function createPinDocument(targetDir: string): McpPinDocument {
  return scanMcpTarget(targetDir).pinDocument;
}

export function serializePinDocument(document: McpPinDocument): string {
  return `${JSON.stringify(document, null, 2)}\n`;
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */
/* ------------------------------------------------------------------ */

export function renderMcpScanTable(result: McpScanResult): string {
  const lines: string[] = [];
  if (result.findings.length === 0) {
    lines.push(
      `mcp-scan: no findings in the analysed subset (${result.scannedFiles.length} file(s) scanned)`,
    );
  } else {
    lines.push(
      `mcp-scan: ${result.findings.length} finding(s) in the analysed subset (${result.scannedFiles.length} file(s) scanned)`,
    );
    for (const finding of result.findings) {
      const where =
        finding.location !== null
          ? `${finding.location.file}${finding.location.line !== null ? `:${finding.location.line}` : ''}`
          : (finding.entity ?? 'mcp target');
      lines.push(`  ${finding.rule} ${finding.severity} ${where} ${finding.message}`);
    }
  }
  for (const warning of result.warnings) lines.push(`  warning: ${warning}`);
  return lines.join('\n');
}

export function renderMcpScanJson(result: McpScanResult): string {
  return JSON.stringify(
    {
      schema: 'arniko.mcp-scan/1',
      target: result.target,
      scannedFiles: result.scannedFiles,
      warnings: result.warnings,
      pins: result.pins,
      findings: result.findings,
    },
    null,
    2,
  );
}

export function renderMcpScanSarif(result: McpScanResult): string {
  const levelFor = (severity: Severity): string =>
    severity === 'critical' || severity === 'high'
      ? 'error'
      : severity === 'medium'
        ? 'warning'
        : 'note';
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'arniko mcp-scan',
            informationUri: 'https://github.com/Dirgha-AI/arniko',
            rules: MCP_SCAN_RULES.map((rule) => ({
              id: rule,
              name: rule,
              shortDescription: { text: RULE_TITLES[rule] },
              fullDescription: { text: REMEDIATION[rule] },
              defaultConfiguration: {
                level: rule === 'E001' ? 'error' : 'warning',
              },
            })),
          },
        },
        results: result.findings.map((finding) => ({
          ruleId: finding.rule,
          level: levelFor(finding.severity),
          message: { text: finding.message },
          locations:
            finding.location !== null
              ? [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: finding.location.file },
                      ...(finding.location.line !== null
                        ? { region: { startLine: finding.location.line } }
                        : {}),
                    },
                  },
                ]
              : [],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

export function renderMcpScanReport(
  result: McpScanResult,
  format: 'table' | 'json' | 'sarif',
): string {
  if (format === 'json') return renderMcpScanJson(result);
  if (format === 'sarif') return renderMcpScanSarif(result);
  return renderMcpScanTable(result);
}
