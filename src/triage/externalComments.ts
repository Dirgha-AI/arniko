/**
 * Parse one bounded external compatibility comment.
 *
 * This module decides comment syntax only. It never reads source files, decides
 * comment placement or applies a suppression to a finding. Native
 * `arniko:ignore` parsing lives in `src/contract/inline.ts` and is unchanged.
 */

export type ExternalCommentLanguage = 'javascript' | 'hash';

/** A malformed directive is distinct from unrelated text and can never match. */
export type ExternalDirective =
  | { error: null; ruleIds: string[] | null }
  | { error: string; ruleIds: null };

const EXTERNAL_TOKEN = /^nosemgrep\b(.*)$/;
const EXTERNAL_RULE_ID = /^[A-Za-z0-9][A-Za-z0-9_./-]*$/;

function invalidExternal(error: string): ExternalDirective {
  return { error, ruleIds: null };
}

/**
 * Parses one complete, bounded comment, not a source line or a string containing
 * comment markers. Placement and application deliberately remain with callers.
 */
export function parseExternalComment(
  text: string,
  language: ExternalCommentLanguage,
): ExternalDirective | null {
  if (typeof text !== 'string') throw new TypeError('comment text must be a string');
  const comment = text.trim();
  let body: string;
  let block = false;

  if (language === 'hash' && comment.startsWith('#') && !/[\r\n]/.test(comment)) {
    body = comment.slice(1).trim();
  } else if (language === 'javascript' && comment.startsWith('//') && !/[\r\n]/.test(comment)) {
    body = comment.slice(2).trim();
  } else if (language === 'javascript' && comment.startsWith('/*') && comment.endsWith('*/')) {
    body = comment.slice(2, -2);
    block = true;
  } else {
    return null;
  }

  if (block) {
    // A multiline block carries one directive line, optionally using the usual
    // leading `*` decoration. Prose beside it is never promoted to a directive.
    const lines = body
      .split(/\r?\n/)
      .map((line) => line.trim().replace(/^\*\s?/, '').trim())
      .filter((line) => line.length > 0);
    if (lines.length !== 1) {
      // If ordinary prose comes first this is not a directive at all. If the
      // token leads and malformed content follows, preserve that explicit error.
      const directiveLine = lines.findIndex((line) => EXTERNAL_TOKEN.test(line));
      return directiveLine === 0
        ? invalidExternal('a block comment must contain exactly one directive line')
        : null;
    }
    body = lines[0] as string;
  }

  const match = EXTERNAL_TOKEN.exec(body);
  if (!match) return null;
  const rest = (match[1] ?? '').trim();
  if (rest.length === 0) return { error: null, ruleIds: null };
  if (!rest.startsWith(':')) {
    return invalidExternal('only an empty rule list or a colon-separated list is supported');
  }

  const list = rest.slice(1).trim();
  if (list.length === 0) return invalidExternal('the rule-id list is empty');
  const ruleIds = list.split(',').map((ruleId) => ruleId.trim());
  if (ruleIds.some((ruleId) => !EXTERNAL_RULE_ID.test(ruleId))) {
    return invalidExternal('the rule-id list contains an empty or invalid id');
  }
  return { error: null, ruleIds };
}

/** True only for a valid directive that covers `ruleId` exactly. */
export function externalDirectiveMatches(
  directive: ExternalDirective | null,
  ruleId: string,
): boolean {
  if (!directive || directive.error !== null) return false;
  return directive.ruleIds === null || directive.ruleIds.includes(ruleId);
}
