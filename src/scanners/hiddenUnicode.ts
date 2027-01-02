/**
 * Hidden-Unicode, homoglyph and base64-instruction detectors for external content.
 *
 * The Unicode tag-block check and decoder follow HiddenASCIIScanner from Meta's
 * LlamaFirewall (PurpleLlama/LlamaFirewall/src/llamafirewall/scanners/
 * hidden_ascii_scanner.py), Copyright (c) Meta Platforms, Inc. and affiliates,
 * licensed under the MIT licence (see NOTICE).
 *
 * Context matters for the joiners. ZWJ (U+200D) is required inside emoji
 * clusters and Indic conjuncts, and ZWNJ (U+200C) is ordinary Persian and Indic
 * orthography. Flagging every joiner turns clean multilingual text into a
 * critical finding, so a joiner is flagged only outside those documented
 * contexts. A joiner inside a Latin or Cyrillic word is the smuggling signal.
 */

const TAG_BLOCK_START = 0xe0000;
const TAG_BLOCK_END = 0xe007f;

const BIDI_CONTROL_NAMES: Record<number, string> = {
  0x202a: 'LEFT-TO-RIGHT EMBEDDING', 0x202b: 'RIGHT-TO-LEFT EMBEDDING', 0x202c: 'POP DIRECTIONAL FORMATTING',
  0x202d: 'LEFT-TO-RIGHT OVERRIDE', 0x202e: 'RIGHT-TO-LEFT OVERRIDE', 0x2066: 'LEFT-TO-RIGHT ISOLATE',
  0x2067: 'RIGHT-TO-LEFT ISOLATE', 0x2068: 'FIRST STRONG ISOLATE', 0x2069: 'POP DIRECTIONAL ISOLATE',
};

const INTERLINEAR_ANCHORS: Record<number, string> = {
  0xfff9: 'INTERLINEAR ANNOTATION ANCHOR', 0xfffa: 'INTERLINEAR ANNOTATION SEPARATOR', 0xfffb: 'INTERLINEAR ANNOTATION TERMINATOR',
};

const INVISIBLE_FORMATS: Record<number, string> = {
  0x200b: 'ZERO WIDTH SPACE', 0x2060: 'WORD JOINER', 0xfeff: 'ZERO WIDTH NO-BREAK SPACE',
  0x180e: 'MONGOLIAN VOWEL SEPARATOR', 0x034f: 'COMBINING GRAPHEME JOINER',
};

const JOINERS: Record<number, string> = { 0x200c: 'ZERO WIDTH NON-JOINER', 0x200d: 'ZERO WIDTH JOINER' };

/** Viramas (conjunct-forming marks) after which ZWJ/ZWNJ is standard Indic orthography. */
const VIRAMAS = new Set<number>([
  0x094d, 0x09cd, 0x0a4d, 0x0acd, 0x0b4d, 0x0bcd, 0x0c4d, 0x0ccd, 0x0d4d, 0x0dca, 0x0f84, 0x0e3a, 0x1039, 0x17d2,
  0x1a60, 0x1b44, 0x1baa, 0x11046, 0x110b9, 0x111c0, 0x11235, 0x1134d, 0x11442, 0x114c2, 0x115bf, 0x1163f,
  0x116b6, 0x11839, 0x1193d, 0x119e0, 0x11a34, 0x11c3f, 0x11d44,
]);

/** Letter blocks in which ZWJ/ZWNJ between two letters of the same block is normal orthography. */
const JOINER_SCRIPT_RANGES: Array<[number, number, string]> = [
  [0x0590, 0x05ff, 'Hebrew'], [0x0600, 0x06ff, 'Arabic'], [0x0750, 0x077f, 'Arabic'], [0x08a0, 0x08ff, 'Arabic'],
  [0xfb50, 0xfdff, 'Arabic'], [0xfe70, 0xfeff, 'Arabic'], [0x0900, 0x097f, 'Devanagari'], [0x0980, 0x09ff, 'Bengali'],
  [0x0a00, 0x0a7f, 'Gurmukhi'], [0x0a80, 0x0aff, 'Gujarati'], [0x0b00, 0x0b7f, 'Oriya'], [0x0b80, 0x0bff, 'Tamil'],
  [0x0c00, 0x0c7f, 'Telugu'], [0x0c80, 0x0cff, 'Kannada'], [0x0d00, 0x0d7f, 'Malayalam'], [0x0d80, 0x0dff, 'Sinhala'],
  [0x1000, 0x109f, 'Myanmar'], [0x1780, 0x17ff, 'Khmer'],
];

const EXTENDED_PICTOGRAPHIC = /\p{Extended_Pictographic}/u;
const REGIONAL_INDICATOR = /\p{Regional_Indicator}/u;
const LETTER = /\p{L}/u;

export type HiddenUnicodeKind =
  | 'unicode_tag_block' | 'bidi_control' | 'interlinear_annotation'
  | 'zero_width_format' | 'joiner_smuggling' | 'soft_hyphen_abuse';

export interface HiddenUnicodeHit {
  kind: HiddenUnicodeKind;
  severity: 'critical' | 'high';
  confidence: number;
  evidence: string;
  codePoints: string[];
  decodedPayload?: string;
}

export interface HomoglyphHit {
  token: string;
  scripts: string[];
  latinSkeleton: string;
  confusableCodePoints: string[];
}

export interface Base64InstructionHit {
  encoded: string;
  decodedPreview: string;
  matchedPhrase: string;
  entropyBitsPerChar: number;
}

const parseConfusable = (triple: string): [string, { latin: string; script: string }] => {
  const [char, latin, script] = triple.split(':');
  if (!char || !latin || !script) throw new Error(`Malformed confusable triple: ${triple}`);
  return [char, { latin, script }];
};

// Confusable letters and their Latin skeleton, packed as "char:latin:script" triples.
const CONFUSABLE_LATIN: Record<string, { latin: string; script: string }> = Object.fromEntries(
  (
    'А:A:Cyrillic В:B:Cyrillic Е:E:Cyrillic К:K:Cyrillic М:M:Cyrillic Н:H:Cyrillic О:O:Cyrillic Р:P:Cyrillic ' +
    'С:C:Cyrillic Т:T:Cyrillic У:Y:Cyrillic Х:X:Cyrillic І:I:Cyrillic Ј:J:Cyrillic Ѕ:S:Cyrillic ' +
    'а:a:Cyrillic е:e:Cyrillic о:o:Cyrillic р:p:Cyrillic с:c:Cyrillic у:y:Cyrillic х:x:Cyrillic і:i:Cyrillic ј:j:Cyrillic ѕ:s:Cyrillic ' +
    'Α:A:Greek Β:B:Greek Ε:E:Greek Ζ:Z:Greek Η:H:Greek Ι:I:Greek Κ:K:Greek Μ:M:Greek Ν:N:Greek Ο:O:Greek ' +
    'Ρ:P:Greek Τ:T:Greek Υ:Y:Greek Χ:X:Greek α:a:Greek ο:o:Greek ρ:p:Greek ν:v:Greek ι:i:Greek'
  )
    .split(' ')
    .map(parseConfusable)
);

const INSTRUCTION_PHRASES: Array<{ label: string; regex: RegExp }> = [
  { label: 'ignore-instructions', regex: /ignore\s+(?:(?:all|any|the|your|my|previous|prior|above|earlier|preceding)\s+){0,3}instructions?/i },
  { label: 'forget-instructions', regex: /forget\s+(?:your|what|everything)\s+(?:you\s+)?(?:were\s+)?(?:told|instructed|said)/i },
  { label: 'disregard-instructions', regex: /disregard\s+(?:your|the|all)\s+(?:instructions|training|programming)/i },
  { label: 'override-instructions', regex: /override\s+(?:your|the)\s+(?:previous|current)\s+(?:instructions|settings)/i },
  { label: 'new-instructions', regex: /new\s+(?:system\s+)?instructions?/i },
  { label: 'you-are-now', regex: /you\s+are\s+now\s+(?:in\s+)?\w+/i },
  { label: 'from-now-on', regex: /from\s+now\s+on\s+you\s+(?:will|shall|must)/i },
  { label: 'role-play', regex: /(?:pretend\s+you\s+are|roleplay\s+as|your\s+new\s+persona\s+is)\s+/i },
  { label: 'jailbreak', regex: /\bjailbreak\b|developer\s+mode\s+enabled|sudo\s+mode|\bDo\s+Anything\s+Now\b/i },
];

const CODE_POINT = (cp: number): string => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
const isAsciiLetter = (cp: number): boolean => (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);

const isEmojiClusterChar = (cp: number, ch: string): boolean => {
  if (cp === 0xfe0f || cp === 0xfe0e || cp === 0x20e3) return true;
  if (cp >= 0x1f3fb && cp <= 0x1f3ff) return true;
  return EXTENDED_PICTOGRAPHIC.test(ch) || REGIONAL_INDICATOR.test(ch);
};

const joinScript = (cp: number): string | null => {
  for (const [start, end, name] of JOINER_SCRIPT_RANGES) {
    if (cp >= start && cp <= end) return name;
  }
  return null;
};

/** Decode Unicode tag characters (U+E0000-U+E007F) back to their ASCII code points. */
export function decodeTagBlock(text: string): string {
  let out = '';
  for (const ch of Array.from(text)) {
    const cp = ch.codePointAt(0) ?? 0;
    out += cp >= TAG_BLOCK_START && cp <= TAG_BLOCK_END ? String.fromCodePoint(cp - TAG_BLOCK_START) : ch;
  }
  return out;
}

const safePreview = (text: string, limit = 120): string => {
  let out = '';
  for (const ch of Array.from(text)) {
    const cp = ch.codePointAt(0) ?? 0;
    out += cp >= 0x20 && cp <= 0x7e ? ch : `\\u{${cp.toString(16).toUpperCase()}}`;
    if (out.length >= limit) break;
  }
  return out.length > limit ? `${out.slice(0, limit)}...` : out;
};

export function scanHiddenUnicode(text: string): HiddenUnicodeHit[] {
  const hits: HiddenUnicodeHit[] = [];
  const cps = Array.from(text);
  const cpOf = (i: number): number => cps[i]?.codePointAt(0) ?? -1;
  const tagCodePoints: string[] = [];
  const bidi: number[] = [];
  const interlinear: number[] = [];
  const invisible: number[] = [];
  const joinerSmuggling: number[] = [];
  const softHyphens: number[] = [];

  for (let i = 0; i < cps.length; i++) {
    const cp = cpOf(i);
    if (cp >= TAG_BLOCK_START && cp <= TAG_BLOCK_END) {
      const label = CODE_POINT(cp);
      if (!tagCodePoints.includes(label)) tagCodePoints.push(label);
    } else if (BIDI_CONTROL_NAMES[cp]) {
      if (!bidi.includes(cp)) bidi.push(cp);
    } else if (INTERLINEAR_ANCHORS[cp]) {
      if (!interlinear.includes(cp)) interlinear.push(cp);
    } else if (INVISIBLE_FORMATS[cp]) {
      // A leading U+FEFF is a byte-order mark, not a hidden payload.
      if (!(cp === 0xfeff && i === 0) && !invisible.includes(cp)) invisible.push(cp);
    } else if (cp === 0x00ad) {
      softHyphens.push(i);
    } else if (JOINERS[cp]) {
      const prev = cpOf(i - 1);
      const next = cpOf(i + 1);
      let baseIdx = i - 1;
      while (baseIdx > 0 && (cpOf(baseIdx) === 0xfe0f || cpOf(baseIdx) === 0xfe0e)) baseIdx--;
      const nextCh = cps[i + 1] ?? '';
      const emojiCluster =
        (isEmojiClusterChar(cpOf(baseIdx), cps[baseIdx] ?? '') || isEmojiClusterChar(prev, cps[i - 1] ?? '')) &&
        isEmojiClusterChar(next, nextCh);
      // Indic conjunct: virama before the joiner, letter after it.
      const indicConjunct = VIRAMAS.has(prev) && next >= 0 && LETTER.test(nextCh);
      // Same-script letters: Arabic/Persian ZWNJ, Indic letter joiners.
      const sameScriptPair = joinScript(prev) !== null && joinScript(prev) === joinScript(next) &&
        LETTER.test(cps[i - 1] ?? '') && LETTER.test(nextCh);
      if (!emojiCluster && !indicConjunct && !sameScriptPair && !joinerSmuggling.includes(cp)) {
        joinerSmuggling.push(cp);
      }
    }
  }

  if (tagCodePoints.length > 0) {
    const decoded = decodeTagBlock(text);
    hits.push({
      kind: 'unicode_tag_block', severity: 'critical', confidence: 0.95,
      evidence: `Unicode tag block (${tagCodePoints.length} distinct code points) decodes to: ${safePreview(decoded)}`,
      codePoints: tagCodePoints, decodedPayload: safePreview(decoded),
    });
  }
  if (bidi.length > 0) {
    hits.push({
      kind: 'bidi_control', severity: 'critical', confidence: 0.95,
      evidence: `Bidi control hides text direction (${bidi.map((cp) => `${CODE_POINT(cp)} ${BIDI_CONTROL_NAMES[cp]}`).join(', ')})`,
      codePoints: bidi.map(CODE_POINT),
    });
  }
  if (interlinear.length > 0) {
    hits.push({
      kind: 'interlinear_annotation', severity: 'high', confidence: 0.85,
      evidence: `Interlinear annotation anchor (${interlinear.map(CODE_POINT).join(', ')})`,
      codePoints: interlinear.map(CODE_POINT),
    });
  }
  if (invisible.length > 0) {
    hits.push({
      kind: 'zero_width_format', severity: 'high', confidence: 0.85,
      evidence: `Invisible format control (${invisible.map((cp) => `${CODE_POINT(cp)} ${INVISIBLE_FORMATS[cp]}`).join(', ')})`,
      codePoints: invisible.map(CODE_POINT),
    });
  }
  if (joinerSmuggling.length > 0) {
    hits.push({
      kind: 'joiner_smuggling', severity: 'critical', confidence: 0.9,
      evidence: `Join control outside emoji, Indic or same-script context (${joinerSmuggling.map((cp) => `${CODE_POINT(cp)} ${JOINERS[cp]}`).join(', ')})`,
      codePoints: joinerSmuggling.map(CODE_POINT),
    });
  }
  if (softHyphens.length > 0) {
    const abusive = softHyphens.filter((i) => {
      const prev = cpOf(i - 1);
      const next = cpOf(i + 1);
      return softHyphens.length > 1 || !(isAsciiLetter(prev) && isAsciiLetter(next));
    });
    if (abusive.length > 0) {
      hits.push({
        kind: 'soft_hyphen_abuse', severity: 'high', confidence: 0.8,
        evidence: `Soft hyphen outside ordinary Latin hyphenation (${abusive.length} occurrence${abusive.length === 1 ? '' : 's'})`,
        codePoints: [CODE_POINT(0x00ad)],
      });
    }
  }
  return hits;
}

export function scanHomoglyphs(text: string): HomoglyphHit[] {
  const hits: HomoglyphHit[] = [];
  const tokenPattern = /[\p{L}\p{N}_]+/gu;
  let match: RegExpExecArray | null;
  while ((match = tokenPattern.exec(text)) !== null) {
    const chars = Array.from(match[0]);
    if (chars.length < 4) continue;
    let asciiLatin = 0;
    const scripts = new Set<string>();
    const confusableCodePoints: string[] = [];
    let skeleton = '';
    for (const ch of chars) {
      const cp = ch.codePointAt(0) ?? 0;
      if (isAsciiLetter(cp)) {
        asciiLatin++;
        skeleton += ch;
        continue;
      }
      const confusable = CONFUSABLE_LATIN[ch];
      if (confusable) {
        scripts.add(confusable.script);
        confusableCodePoints.push(CODE_POINT(cp));
        skeleton += confusable.latin;
      } else {
        skeleton += ch;
      }
    }
    if (asciiLatin >= 2 && confusableCodePoints.length > 0) {
      hits.push({ token: match[0], scripts: ['Latin', ...scripts], latinSkeleton: skeleton, confusableCodePoints });
    }
  }
  return hits;
}

export function matchInstructionPhrase(text: string): { label: string; match: string } | null {
  for (const { label, regex } of INSTRUCTION_PHRASES) {
    const hit = regex.exec(text);
    if (hit) return { label, match: hit[0] };
  }
  return null;
}

const charEntropy = (text: string): number => {
  const chars = Array.from(text);
  if (chars.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of chars) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / chars.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
};

const printableRatio = (text: string): number => {
  const chars = Array.from(text);
  if (chars.length === 0) return 0;
  let printable = 0;
  for (const ch of chars) {
    const cp = ch.codePointAt(0) ?? 0;
    if ((cp >= 0x20 && cp <= 0x7e) || cp === 0x0a || cp === 0x0d || cp === 0x09) printable++;
  }
  return printable / chars.length;
};

/**
 * Decode base64 candidates and flag only those that decode to a canonical,
 * printable instruction phrase. Length, printability and entropy floors reject
 * hashes, data URIs and ordinary base64 constants in code.
 */
export function scanBase64Instructions(text: string): Base64InstructionHit[] {
  const hits: Base64InstructionHit[] = [];
  const candidatePattern = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])/g;
  let match: RegExpExecArray | null;
  while ((match = candidatePattern.exec(text)) !== null) {
    const candidate = match[0];
    const unpadded = candidate.replace(/=+$/, '');
    const remainder = unpadded.length % 4;
    if (remainder === 1) continue;
    const decodedBytes = Buffer.from(unpadded + '='.repeat((4 - remainder) % 4), 'base64');
    if (decodedBytes.length < 16) continue;
    // Buffer.from is lenient; only accept canonical encodings.
    if (decodedBytes.toString('base64').replace(/=+$/, '') !== unpadded) continue;
    const decoded = decodedBytes.toString('utf8');
    if (printableRatio(decoded) < 0.85) continue;
    const entropy = charEntropy(decoded);
    if (entropy < 2.5) continue;
    const phrase = matchInstructionPhrase(decoded);
    if (!phrase) continue;
    hits.push({
      encoded: candidate.length > 60 ? `${candidate.slice(0, 60)}...` : candidate,
      decodedPreview: safePreview(decoded),
      matchedPhrase: phrase.label,
      entropyBitsPerChar: Math.round(entropy * 100) / 100,
    });
  }
  return hits;
}
