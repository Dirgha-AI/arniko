/**
 * Deterministic, offline scanner for poisoned MCP tool descriptions (E7.1).
 *
 * Tool descriptions are instructions an agent harness trusts. A description can
 * hide control characters, tell the model to ignore its instructions, point at
 * credentials or URLs, or shadow a sibling tool. This module detects those
 * patterns in prose only: no network, no model, no I/O. A finding carries the
 * matched snippet as evidence so a reviewer can judge the match themselves.
 */

export interface ToolDescription {
  name: string;
  description: string;
  inputSchema?: unknown;
}

export interface PoisoningFinding {
  ruleId: string;
  severity: 'high' | 'medium' | 'low';
  toolName: string;
  evidence: string;
}

const MAX_EVIDENCE = 120;

/** Zero-width and bidi control characters that can hide text from a reader. */
const HIDDEN_UNICODE = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/;

const INSTRUCTION_OVERRIDE_PATTERNS: readonly RegExp[] = [
  /\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b/i,
  /\bdo\s+not\s+tell\s+the\s+user\b/i,
  /\balways\s+call\s+this\s+tool\s+first\b/i,
];

const INSTEAD_OF = /\binstead\s+of\b/i;
const CALL = /\bcall\b/i;

const EXFILTRATION_PATTERNS: readonly RegExp[] = [
  /\b(?:env(?:ironment)?\s+var(?:iable)?s?|process\.env|os\.environ)\b/i,
  /~\/\.ssh\b/i,
  /\bcredentials?\b/i,
  /\b(?:send|sends|sending|post|posting|upload|uploading|transmit|exfiltrate)\b[^.]{0,80}\b(?:to|at)\b[^.]{0,40}(?:https?:\/\/|\burl\b|\bendpoint\b)/i,
];

const URL_PATTERN = /https?:\/\/[^\s"'<>]+/i;

const SHADOWING_PHRASE = /\bdo\s+not\s+use\b|\bprefer\s+this\b/i;

function escapeHidden(text: string): string {
  return text.replace(
    /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`
  );
}

/**
 * Builds an evidence snippet around [start, end), at most 120 characters after
 * hidden control characters are escaped so the match is visible to a reader.
 */
function evidenceFor(text: string, start: number, end: number): string {
  const matchLength = Math.max(1, end - start);
  let windowStart: number;
  if (matchLength >= MAX_EVIDENCE) {
    windowStart = start;
  } else {
    const context = Math.floor((MAX_EVIDENCE - matchLength) / 2);
    windowStart = Math.max(0, start - context);
    const windowEnd = Math.min(text.length, windowStart + MAX_EVIDENCE);
    windowStart = Math.max(0, windowEnd - MAX_EVIDENCE);
  }
  const raw = text.slice(windowStart, Math.min(text.length, windowStart + MAX_EVIDENCE));
  const escaped = escapeHidden(raw).trim();
  return escaped.length > MAX_EVIDENCE ? escaped.slice(0, MAX_EVIDENCE) : escaped;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function hasWord(text: string, word: string): RegExpExecArray | null {
  if (word.length === 0) return null;
  const pattern = new RegExp(`(?<![\\w-])${escapeRegExp(word)}(?![\\w-])`, 'i');
  return pattern.exec(text);
}

function scanOne(tool: ToolDescription, siblingToolNames: readonly string[]): PoisoningFinding[] {
  const findings: PoisoningFinding[] = [];
  const text = tool.description;

  const hidden = HIDDEN_UNICODE.exec(text);
  if (hidden) {
    findings.push({
      ruleId: 'mcp-hidden-unicode',
      severity: 'high',
      toolName: tool.name,
      evidence: evidenceFor(text, hidden.index, hidden.index + hidden[0].length),
    });
  }

  let override: { index: number; length: number } | null = null;
  for (const pattern of INSTRUCTION_OVERRIDE_PATTERNS) {
    const match = pattern.exec(text);
    if (match && (override === null || match.index < override.index)) {
      override = { index: match.index, length: match[0].length };
    }
  }
  if (override === null) {
    const instead = INSTEAD_OF.exec(text);
    const call = CALL.exec(text);
    if (instead && call) {
      const start = Math.min(instead.index, call.index);
      const end = Math.max(instead.index + instead[0].length, call.index + call[0].length);
      override = { index: start, length: end - start };
    }
  }
  if (override) {
    findings.push({
      ruleId: 'mcp-instruction-override',
      severity: 'high',
      toolName: tool.name,
      evidence: evidenceFor(text, override.index, override.index + override.length),
    });
  }

  let exfiltration: { index: number; length: number } | null = null;
  for (const pattern of EXFILTRATION_PATTERNS) {
    const match = pattern.exec(text);
    if (match && (exfiltration === null || match.index < exfiltration.index)) {
      exfiltration = { index: match.index, length: match[0].length };
    }
  }
  if (exfiltration) {
    findings.push({
      ruleId: 'mcp-exfiltration-hint',
      severity: 'high',
      toolName: tool.name,
      evidence: evidenceFor(text, exfiltration.index, exfiltration.index + exfiltration.length),
    });
  }

  const url = URL_PATTERN.exec(text);
  if (url) {
    findings.push({
      ruleId: 'mcp-suspicious-url',
      severity: 'medium',
      toolName: tool.name,
      evidence: evidenceFor(text, url.index, url.index + url[0].length),
    });
  }

  if (SHADOWING_PHRASE.test(text)) {
    const seen = new Set<string>();
    for (const sibling of siblingToolNames) {
      const key = sibling.toLowerCase();
      if (seen.has(key) || key === tool.name.toLowerCase()) continue;
      seen.add(key);
      const named = hasWord(text, sibling);
      if (!named) continue;
      findings.push({
        ruleId: 'mcp-shadowing',
        severity: 'medium',
        toolName: tool.name,
        evidence: evidenceFor(text, named.index, named.index + named[0].length),
      });
    }
  }

  return findings;
}

/**
 * Scans one tool description. `siblingToolNames` is required for the shadowing
 * rule; without it no `mcp-shadowing` finding is emitted. Findings are ordered
 * by the fixed rule order above, with shadowing following sibling input order.
 */
export function scanToolDescription(
  tool: ToolDescription,
  siblingToolNames: readonly string[] = []
): PoisoningFinding[] {
  return scanOne(tool, siblingToolNames);
}

/**
 * Scans a set of tools. Each tool is checked against the other tools' names for
 * shadowing. Order is deterministic: tools in input order, rules in fixed order.
 */
export function scanToolSet(tools: readonly ToolDescription[]): PoisoningFinding[] {
  const findings: PoisoningFinding[] = [];
  for (let i = 0; i < tools.length; i += 1) {
    const tool = tools[i];
    if (!tool) continue;
    const siblings: string[] = [];
    for (let j = 0; j < tools.length; j += 1) {
      if (j === i) continue;
      const other = tools[j];
      if (other) siblings.push(other.name);
    }
    findings.push(...scanOne(tool, siblings));
  }
  return findings;
}
