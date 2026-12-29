/**
 * The credential detector.
 *
 * Three passes, in the order that keeps false positives down:
 *
 * 1. **Prefilter.** A rule's keywords must appear on the line (or anywhere in the
 *    file, for a rule that matches across lines) before its expression is tried.
 *    A tree with no provider names costs one lowercase search per rule.
 * 2. **Match and shape.** The first capture group is the credential. A rule with
 *    an entropy floor rejects a value that is the right length and the wrong
 *    shape — `AAAAAAAA…` passes every regex ever written.
 * 3. **Suppress.** A value matching the pack's denylist is discarded with the
 *    reason the entry gives. A value that is one half of a declared pair is
 *    folded into the pair rather than reported alone.
 *
 * Nothing here talks to a network. That is `validate.ts`, and it is opt-in.
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join, relative, resolve, sep } from 'node:path';
import { decodeCandidates } from './decode.js';
import type { CompiledAllowlist, CompiledPack, CompiledRule } from './pack.js';
import type { DecodeStep, HistoryOrigin, SecretMatch } from './types.js';

/** Directories a credential scan never enters: vendored code is not the customer's. */
const SKIP_DIRECTORIES = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'bower_components',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  'dist',
  'build',
  '.next',
  '.cache',
]);

/** Extensions that are never text, so a regex over them is wasted work. */
const SKIP_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.svg', '.webp', '.tif', '.tiff',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.zip', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.jar', '.war',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.exe', '.dll', '.so', '.dylib', '.o', '.a', '.class', '.wasm', '.bin',
  '.mp3', '.mp4', '.mov', '.avi', '.mkv', '.wav', '.flac',
  '.pyc', '.pdb', '.DS_Store',
]);

/** A file larger than this is not a source file, and scanning it is a denial of service. */
const MAX_FILE_BYTES = 4 * 1024 * 1024;

export interface DetectOptions {
  /** Files above this size are skipped and named. */
  maxFileBytes?: number;
  /** Extra directory names to skip, beside the built-in list. */
  exclude?: string[];
  /**
   * Unwrap encoded values before matching. On when the pack asks for it, which
   * is where the policy lives: `false` here is how a caller runs the pack's
   * rules over literal text only.
   */
  decode?: boolean;
  /**
   * The files a target selection chose, absolute. When present, the walk reads
   * only these files: the CLI's target selection is the authority on what a
   * scan reads, and a scanner that walked the tree again would read files the
   * operator excluded.
   */
  files?: string[];
}

export interface DetectResult {
  matches: PairedMatch[];
  filesScanned: number;
  /** Files skipped, with the reason, so a scan never silently narrows itself. */
  skipped: Array<{ file: string; reason: string }>;
}

/** Shannon entropy in bits per character. */
export function entropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const character of value) counts.set(character, (counts.get(character) ?? 0) + 1);
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/**
 * Redacts a credential for evidence.
 *
 * The first and last two characters survive so an operator can tell two keys
 * apart in a report; the middle never does. A value shorter than twelve
 * characters is redacted whole, because four characters is most of it.
 */
export function redact(value: string): string {
  if (value.length < 12) return '[REDACTED]';
  return `${value.slice(0, 2)}${'*'.repeat(Math.min(value.length - 4, 12))}${value.slice(-2)}`;
}

/**
 * Whether a path is one a credential scan never opens.
 *
 * `file` is judged relative to the tree being scanned: a directory name in the
 * tree decides, not a directory name above it. An absolute path that merely
 * happens to live under a checkout at `/vercel/.cache/...` or a `node_modules`
 * copy of this package would otherwise silence the whole scan — every file
 * dropped, none named — which is the silent narrowing this module exists to
 * prevent.
 *
 * Exported because a history scan filters a blob by the path it lived at, and
 * two answers to "is this file text worth reading" would drift apart.
 */
export function isSkippedPath(file: string, extra: Set<string>): boolean {
  const parts = file.split(sep);
  for (const part of parts) if (SKIP_DIRECTORIES.has(part) || extra.has(part)) return true;
  const dot = file.lastIndexOf('.');
  return dot >= 0 && SKIP_EXTENSIONS.has(file.slice(dot).toLowerCase());
}

/** Every text file under a root, depth first, in a stable order. */
export function walkTextFiles(root: string, options: DetectOptions = {}): { files: string[]; skipped: DetectResult['skipped'] } {
  const extra = new Set(options.exclude ?? []);
  const limit = options.maxFileBytes ?? MAX_FILE_BYTES;
  const selected = options.files ? new Set(options.files.map((file) => resolve(file))) : null;
  const files: string[] = [];
  const skipped: DetectResult['skipped'] = [];

  // The target selection is the one contract: read exactly the files it chose,
  // even one under a directory this walker would skip on its own.
  if (selected) {
    for (const file of [...selected].sort()) {
      let size = 0;
      try {
        size = statSync(file).size;
      } catch {
        skipped.push({ file, reason: 'unreadable file' });
        continue;
      }
      if (size > limit) {
        skipped.push({ file, reason: `${size} bytes is above the ${limit}-byte scan limit` });
        continue;
      }
      files.push(file);
    }
    return { files, skipped };
  }

  const visit = (current: string): void => {
    let entries;
    try {
      entries = readdirSync(current, { withFileTypes: true });
    } catch (error) {
      skipped.push({ file: current, reason: `unreadable directory: ${(error as Error).message}` });
      return;
    }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(current, entry.name);
      // Judged from the scanned root down: the workspace's own directory names
      // (a checkout under `.cache/`, an install inside `node_modules/`) are not
      // part of the tree being scanned and must not silence it.
      const inTree = relative(root, path);
      if (entry.isSymbolicLink()) {
        skipped.push({ file: path, reason: 'symbolic link; not followed' });
        continue;
      }
      if (entry.isDirectory()) {
        if (SKIP_DIRECTORIES.has(entry.name) || extra.has(entry.name)) continue;
        visit(path);
        continue;
      }
      if (!entry.isFile()) continue;
      if (isSkippedPath(inTree, extra)) continue;
      const size = statSync(path).size;
      if (size > limit) {
        skipped.push({ file: path, reason: `${size} bytes is above the ${limit}-byte scan limit` });
        continue;
      }
      files.push(path);
    }
  };

  visit(root);
  return { files, skipped };
}

/** True when the entry's keywords, if it declares any, appear in the context. */
function keywordsPresent(keywords: readonly string[], context: string): boolean {
  if (keywords.length === 0) return true;
  const lowered = context.toLowerCase();
  return keywords.some((keyword) => lowered.includes(keyword));
}

/** Whether one allowlist's criteria match a match in a file. */
function allowlistMatches(
  allowlist: CompiledAllowlist,
  secret: string,
  file: string,
  context: string,
  matched = context
): boolean {
  const hits: boolean[] = [];
  if (allowlist.paths.length > 0) {
    const normalized = file.replace(/\\/g, '/');
    hits.push(
      allowlist.paths.some((pattern) => {
        pattern.lastIndex = 0;
        return pattern.test(normalized);
      })
    );
  }
  if (allowlist.regexes.length > 0) {
    const target =
      allowlist.regexTarget === 'line' ? context : allowlist.regexTarget === 'match' ? matched : secret;
    hits.push(
      allowlist.regexes.some((pattern) => {
        pattern.lastIndex = 0;
        return pattern.test(target);
      })
    );
  }
  if (allowlist.stopwords.length > 0) {
    const lowered = secret.toLowerCase();
    hits.push(allowlist.stopwords.some((word) => lowered.includes(word)));
  }
  if (hits.length === 0) return false;
  return allowlist.condition === 'AND' ? hits.every(Boolean) : hits.some(Boolean);
}

/**
 * Whether a value is one the pack declares safe to publish, or one its
 * allowlists exclude.
 *
 * The denylist is a value-shape rule; allowlists can also be scoped to a path
 * or narrowed by a stopword. Both return a reason so a suppressed match can say
 * why it was discarded.
 */
export function denied(
  pack: CompiledPack,
  secret: string,
  context: string,
  file = '',
  rule?: CompiledRule,
  matched = context
): { id: string; reason: string } | null {
  for (const allowlist of rule?.allowlists ?? []) {
    if (allowlistMatches(allowlist, secret, file, context, matched)) {
      return { id: allowlist.id, reason: allowlist.description };
    }
  }
  for (const allowlist of pack.allowlists ?? []) {
    if (allowlistMatches(allowlist, secret, file, context, matched)) {
      return { id: allowlist.id, reason: allowlist.description };
    }
  }
  for (const entry of pack.denylist) {
    entry.pattern.lastIndex = 0;
    if (!entry.pattern.test(secret)) continue;
    if (!keywordsPresent(entry.keywords, context)) continue;
    return { id: entry.id, reason: entry.reason };
  }
  return null;
}

/**
 * One file, prepared once.
 *
 * The lowercase copy and the line split are the expensive part of a scan with a
 * pack this size: a rule reads both, and two hundred rules per file would build
 * them two hundred times. They are built here once and shared.
 */
interface FileView {
  text: string;
  lowered: string;
  lines: string[];
}

function viewOf(text: string): FileView {
  return { text, lowered: text.toLowerCase(), lines: text.split('\n') };
}

/** The credential a match captures, honouring an explicit secretGroup. */
function capturedSecret(rule: CompiledRule, match: RegExpExecArray): string | undefined {
  if (rule.secretGroup !== undefined) return match[rule.secretGroup];
  return match[1] ?? match[0];
}

/** Whether a rule's path expression, if any, includes this file. */
function pathMatches(rule: CompiledRule, file: string): boolean {
  if (rule.pathPattern === undefined) return true;
  rule.pathPattern.lastIndex = 0;
  return rule.pathPattern.test(file.replace(/\\/g, '/'));
}

/** Every raw match of one rule against one prepared file. */
function matchRule(rule: CompiledRule, view: FileView, file: string, gate = true): SecretMatch[] {
  const found: SecretMatch[] = [];
  const { text, lines } = view;
  if (!pathMatches(rule, file)) return found;
  // The keyword gate is per file, not per line: `SECRET=` on one line and the
  // value on the next is ordinary in YAML, and a line-scoped gate drops it.
  // The context a denylist entry narrows on is still the line.
  //
  // A decoded payload skips the gate, because the payload holds the credential
  // and not the name of its provider. What replaces the gate there is the pack's
  // decode policy, which lists only rules whose expression is specific on its own.
  if (gate && rule.keywords.length > 0 && !rule.keywords.some((keyword) => view.lowered.includes(keyword))) {
    return found;
  }

  if (rule.multiline) {
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.pattern.exec(text)) !== null) {
      const secret = capturedSecret(rule, match);
      if (secret === undefined || secret === '') {
        if (match[0].length === 0) rule.pattern.lastIndex += 1;
        continue;
      }
      if (rule.entropy !== undefined && entropy(secret) < rule.entropy) {
        if (match[0].length === 0) rule.pattern.lastIndex += 1;
        continue;
      }
      const line = text.slice(0, match.index).split('\n').length;
      found.push({ rule, file, line, column: 1, secret, context: lines[line - 1] ?? '', matched: match[0] });
      if (match[0].length === 0) rule.pattern.lastIndex += 1;
    }
    return found;
  }

  for (const [index, line] of lines.entries()) {
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.pattern.exec(line)) !== null) {
      const secret = capturedSecret(rule, match);
      if (secret !== undefined && secret !== '' && (rule.entropy === undefined || entropy(secret) >= rule.entropy)) {
        found.push({ rule, file, line: index + 1, column: (match.index ?? 0) + 1, secret, context: line, matched: match[0] });
      }
      if (match[0].length === 0) rule.pattern.lastIndex += 1;
    }
  }
  return found;
}

/** A match with the partner a rule declared, when one is within its window. */
export interface PairedMatch {
  match: SecretMatch;
  /** The partner's match, when the rule declares one and it exists nearby. */
  component: SecretMatch | null;
  /** Set when a denylist entry discarded this value. */
  suppressed: { id: string; reason: string } | null;
  /**
   * Encodings unwrapped to reach this value, outermost first.
   *
   * Present only when the file did not hold the credential in plain text. The
   * match's own line and column are then the encoded form's position, so a
   * reader who opens the file sees what the scan saw.
   */
  decoded?: DecodeStep[];
  /**
   * The rule whose value the decode produced.
   *
   * A pair can mix the two forms, so this names which half was encoded rather
   * than leaving a reader to assume it was the one the finding is titled after.
   */
  decodedRuleId?: string;
  /** The commits that carried the blob, for a history scan. */
  origin?: HistoryOrigin;
}

/**
 * Pairs each match with its declared component, keeping the closest candidate.
 *
 * A rule with a component and no partner is dropped: an AWS secret access key
 * alone in a file is a shape, and reporting it as a live credential would be a
 * claim the file does not support. The bare rule still reports when it is the
 * one that matched directly and declares nothing.
 */
function pairMatches(pack: CompiledPack, matches: SecretMatch[]): PairedMatch[] {
  const byRule = new Map<string, SecretMatch[]>();
  for (const match of matches) {
    const list = byRule.get(match.rule.id) ?? [];
    list.push(match);
    byRule.set(match.rule.id, list);
  }

  const paired: PairedMatch[] = [];
  const consumed = new Set<SecretMatch>();

  // Composites first, so a rule's component is known before it is considered
  // for standalone reporting.
  for (const match of matches) {
    const declared = match.rule.components ?? [];
    if (declared.length === 0) continue;
    let best: SecretMatch | null = null;
    for (const component of declared) {
      for (const candidate of byRule.get(component.id) ?? []) {
        if (candidate.file !== match.file) continue;
        if (consumed.has(candidate)) continue;
        if (Math.abs(candidate.line - match.line) > component.within) continue;
        // A tie goes to the nearer partner; a tie at equal distance goes to the
        // earlier one, which keeps the pairing deterministic.
        if (best === null || Math.abs(candidate.line - match.line) < Math.abs(best.line - match.line)) best = candidate;
      }
    }
    // A declared pair with no partner is not reported: half a credential is a
    // shape, and claiming it is a live secret would say more than the file does.
    if (best === null) continue;
    consumed.add(best);
    paired.push({ match, component: best, suppressed: null });
  }

  for (const match of matches) {
    if (consumed.has(match)) continue;
    if ((match.rule.components ?? []).length > 0) continue;
    paired.push({ match, component: null, suppressed: null });
  }

  for (const entry of paired) {
    const context = `${entry.match.context}\n${entry.component?.context ?? ''}`;
    const head = denied(pack, entry.match.secret, context, entry.match.file, entry.match.rule as CompiledRule, entry.match.matched);
    const partner = entry.component
      ? denied(
          pack,
          entry.component.secret,
          context,
          entry.component.file,
          entry.component.rule as CompiledRule,
          entry.component.matched
        )
      : null;
    if (head !== null && partner === null && entry.component !== null) {
      // The key id is a documented placeholder and the secret beside it is not.
      // Reporting the placeholder would be noise; dropping the pair would lose
      // the credential. The partner becomes the finding.
      paired.splice(paired.indexOf(entry), 1, { match: entry.component, component: null, suppressed: partner });
      continue;
    }
    entry.suppressed = head;
  }

  // Deduplication runs over the entries that will be reported. A suppressed
  // entry is one the denylist has already decided not to report, and letting it
  // win here would delete the clean finding on the same value when the caller
  // drops suppressed rows: nothing would be left where a finding belonged.
  const clean = paired.filter((entry) => entry.suppressed === null);

  // Two key ids beside one secret would otherwise report that secret twice.
  // The composite is the credential, so it is deduplicated by value.
  const seen = new Set<string>();
  const unique = clean.filter((entry) => {
    // A pair is identified by the credential that makes it, which is the
    // component's value when there is one.
    const credential = entry.component?.secret ?? entry.match.secret;
    const key = `${entry.match.rule.id}\u0000${credential}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  // One value, one finding. A Supabase service key is a JWT as well as a
  // service key, and the pass above does not catch a value two different rules
  // both explained: the reader gets one row for one credential. Severity decides
  // which explanation survives, and a tie goes to the rule with more keyword
  // gates, which is the narrower one: a rule that names its provider beats a
  // rule that matches the shape.
  const rank: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };
  const score = (entry: PairedMatch): [number, number] => [
    rank[entry.match.rule.severity] ?? 0,
    entry.match.rule.keywords.length,
  ];
  const stronger = (candidate: PairedMatch, existing: PairedMatch): boolean => {
    const [candidateSeverity, candidateKeywords] = score(candidate);
    const [existingSeverity, existingKeywords] = score(existing);
    return candidateSeverity !== existingSeverity
      ? candidateSeverity > existingSeverity
      : candidateKeywords > existingKeywords;
  };
  const kept: PairedMatch[] = [];
  const byValue = new Map<string, number>();
  for (const entry of unique) {
    const credential = entry.component?.secret ?? entry.match.secret;
    const key = `${entry.match.file}\u0000${credential}`;
    const at = byValue.get(key);
    if (at === undefined) {
      byValue.set(key, kept.length);
      kept.push(entry);
      continue;
    }
    const existing = kept[at];
    if (existing !== undefined && stronger(entry, existing)) kept[at] = entry;
  }
  // The suppressed rows travel back as they were; the caller decides what to do
  // with them, and nothing here competes with a finding that will be reported.
  return [...kept, ...paired.filter((entry) => entry.suppressed !== null)];
}

/** Where an offset in a text sits, in the coordinates a reader uses. */
function positionOf(text: string, offset: number): { line: number; column: number } {
  let line = 1;
  let lineStart = 0;
  const end = Math.min(Math.max(offset, 0), text.length);
  for (let index = 0; index < end; index += 1) {
    if (text.charCodeAt(index) === 0x0a) {
      line += 1;
      lineStart = index + 1;
    }
  }
  return { line, column: end - lineStart + 1 };
}

/** A match a decode produced, with the chain that reached it. */
interface DecodedMatch {
  match: SecretMatch;
  steps: DecodeStep[];
}

/**
 * Credentials that only appear once an encoded value is unwrapped.
 *
 * The match is relocated to the encoded form's own line and column, because that
 * is where a reader has to go to delete it. Its context becomes the line around
 * that position, so the denylist tests the words the file actually shows: a
 * placeholder value is still a placeholder when a pipeline wrapped it in base64.
 *
 * A decode that matches nothing contributes nothing. There is no finding for a
 * well-formed blob, because a blob is not evidence of a credential.
 */
function decodedMatches(pack: CompiledPack, text: string, file: string): DecodedMatch[] {
  const policy = pack.decode;
  if (policy === undefined || policy.ruleIds.size === 0) return [];
  const candidates = decodeCandidates(text, { encodings: policy.encodings, maxDepth: policy.maxDepth });
  if (candidates.length === 0) return [];

  const lines = text.split('\n');
  const found: DecodedMatch[] = [];

  for (const candidate of candidates) {
    const view = viewOf(candidate.text);
    const matches: SecretMatch[] = [];
    for (const rule of pack.rules) {
      if (!policy.ruleIds.has(rule.id)) continue;
      matches.push(...matchRule(rule, view, file, false));
    }
    if (matches.length === 0) continue;
    const { line, column } = positionOf(text, candidate.offset);
    const context = lines[line - 1] ?? '';
    for (const match of matches) {
      found.push({ match: { ...match, file, line, column, context }, steps: candidate.steps });
    }
  }
  return found;
}

/**
 * Every match, literal and unwrapped, paired in one pass.
 *
 * One pass matters because a pair can be split across the two forms: a key id in
 * plain sight beside a secret access key that a pipeline encoded. Pairing each
 * form separately would report the id as an unmatched shape and lose the secret,
 * which is the finding.
 */
function pairAll(pack: CompiledPack, raw: SecretMatch[], decoded: DecodedMatch[]): PairedMatch[] {
  if (decoded.length === 0) return pairMatches(pack, raw);
  const chains = new Map<SecretMatch, DecodeStep[]>();
  for (const entry of decoded) chains.set(entry.match, entry.steps);
  const paired = pairMatches(pack, [...raw, ...decoded.map((entry) => entry.match)]);
  return paired.map((entry) => {
    const head = chains.get(entry.match);
    if (head !== undefined) return { ...entry, decoded: head, decodedRuleId: entry.match.rule.id };
    const partner = entry.component === null ? undefined : chains.get(entry.component);
    if (partner !== undefined && entry.component !== null) {
      return { ...entry, decoded: partner, decodedRuleId: entry.component.rule.id };
    }
    return entry;
  });
}

/** Detection over one tree. *//** Detection over one tree. */
export function detectTree(root: string, pack: CompiledPack, options: DetectOptions = {}): DetectResult {
  const { files, skipped } = walkTextFiles(root, options);
  const matches: SecretMatch[] = [];
  const decoded: DecodedMatch[] = [];

  for (const file of files) {
    let text: string;
    try {
      text = readFileSync(file, 'utf8');
    } catch (error) {
      skipped.push({ file, reason: `unreadable: ${(error as Error).message}` });
      continue;
    }
    // A NUL byte is what a text file never has; a UTF-16 file is not worth a guess.
    if (text.includes('\u0000')) {
      skipped.push({ file, reason: 'binary content' });
      continue;
    }
    const name = relative(root, file);
    const view = viewOf(text);
    for (const rule of pack.rules) matches.push(...matchRule(rule, view, name));
    if (options.decode !== false) decoded.push(...decodedMatches(pack, text, name));
  }

  return {
    matches: pairAll(pack, matches, decoded).filter((entry) => entry.suppressed === null),
    filesScanned: files.length,
    skipped,
  };
}

/**
 * Detection over one file on disk, for a caller that pointed the scan at a file.
 *
 * A file is not a tree, and walking it as one reports an unreadable directory
 * and zero findings, which reads as a clean file. This applies the same size and
 * binary guards and says which one stopped it.
 */
export function detectFile(
  file: string,
  pack: CompiledPack,
  maxFileBytes?: number,
  options: { decode?: boolean } = {}
): DetectResult {
  const limit = maxFileBytes ?? MAX_FILE_BYTES;
  const name = basename(file);
  const skipped = (reason: string): DetectResult => ({ matches: [], filesScanned: 0, skipped: [{ file: name, reason }] });

  let text: string;
  try {
    const size = statSync(file).size;
    if (size > limit) return skipped(`${size} bytes is above the ${limit}-byte scan limit`);
    text = readFileSync(file, 'utf8');
  } catch (error) {
    return skipped(`unreadable: ${(error as Error).message}`);
  }
  if (text.includes('\u0000')) return skipped('binary content');

  const view = viewOf(text);
  const matches: SecretMatch[] = [];
  for (const rule of pack.rules) matches.push(...matchRule(rule, view, name));
  return {
    matches: pairAll(pack, matches, options.decode === false ? [] : decodedMatches(pack, text, name)).filter(
      (entry) => entry.suppressed === null
    ),
    filesScanned: 1,
    skipped: [],
  };
}

/** Detection over one file's text, for a caller that already holds it. */
export function detectText(
  text: string,
  file: string,
  pack: CompiledPack,
  options: { decode?: boolean } = {}
): PairedMatch[] {
  const matches: SecretMatch[] = [];
  const view = viewOf(text);
  for (const rule of pack.rules) matches.push(...matchRule(rule, view, file));
  // Suppressed rows stay in this result, because a caller here decides what to do
  // with them.
  return pairAll(pack, matches, options.decode === false ? [] : decodedMatches(pack, text, file));
}
