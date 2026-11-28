/**
 * Weak hash (CWE-327, CWE-328).
 *
 * MD5 and SHA-1 are replaced by SHA-256 in the same constructor, which is a
 * rename of the algorithm and changes nothing else about the call. That is the
 * whole safe subset.
 *
 * It stops when the digest is a password. A fast digest of any width is the
 * wrong answer for a password, and md5 → sha256 on a password column is a
 * change that reads like a fix and buys nothing. The recipe refuses that site
 * and names the family that would help.
 *
 * It also stops at every legacy cipher and at pyca's constructors. `DES.new`
 * and `hashes.MD5()` need a migration of key size, mode and IV handling, not a
 * rename, so no patch is offered.
 */

import { calleeText, callsOf, endOffset, enclosing, isPlainString, startOffset, stringValue, text } from './nodes.js';
import type { AutofixRecipe, RecipeContext, RecipeMatch } from '../types.js';

const WEAK_DIGEST = /^(md5|md4|sha1)$/;
/** Weak primitives whose replacement is not the same call with a new name. */
const LEGACY_CONSTRUCTOR = /^(MD5|SHA|SHA1|DES|DES3|ARC4|RC4)$/;
const PASSWORD_CONTEXT = /password|passwd|pwd/i;
const STATEMENTS = ['expression_statement', 'assignment', 'variable_declarator', 'lexical_declaration', 'return_statement'];

function rows(node: { startPosition: { row: number }; endPosition: { row: number } }): { startRow: number; endRow: number } {
  return { startRow: node.startPosition.row, endRow: node.endPosition.row };
}

function statementText(ctx: RecipeContext, call: Parameters<typeof enclosing>[0]): string {
  const statement = enclosing(call, STATEMENTS);
  return statement ? text(ctx, statement) : text(ctx, call);
}

/** `hashlib.md5` inside a password expression is still a password hash. */
function passwordRefusal(ctx: RecipeContext, call: Parameters<typeof enclosing>[0]): string | null {
  return PASSWORD_CONTEXT.test(statementText(ctx, call))
    ? 'the digest is over a password, and a stronger fast digest is still a fast digest; use scrypt, argon2 or bcrypt, which changes the stored format'
    : null;
}

export const weakHashRecipe: AutofixRecipe = {
  id: 'arniko.autofix.weak-hash',
  title: 'Move a broken hash to SHA-256',
  class: 'weak-hash',
  target: {
    ruleIdPrefixes: ['arniko.weak-crypto', 'benchmark.weak-hash', 'benchmark.weak-random'],
    cwes: ['327', '328'],
  },
  languages: ['py', 'js', 'ts'],
  rationale:
    'md5, md4 and sha1 become sha256 in the same constructor. The call keeps its arguments, its variable and its stream, so only the digest width and strength change.',

  visit(ctx: RecipeContext): RecipeMatch[] {
    const matches: RecipeMatch[] = [];

    for (const call of callsOf(ctx)) {
      const callee = calleeText(ctx, call);
      const args = call.childForFieldName('arguments');

      if (ctx.language === 'py') {
        const member = call.childForFieldName('function');
        const receiver = member?.childForFieldName('object')?.text ?? '';

        if (member?.type === 'attribute' && WEAK_DIGEST.test(member.childForFieldName('attribute')?.text ?? '')) {
          if (receiver !== 'hashlib') {
            matches.push({
              ...rows(call),
              edits: [],
              decline: `${callee} is not the hashlib module, so the receiver may not be a hash at all; the replacement is not knowable from the name`,
            });
            continue;
          }
          const password = passwordRefusal(ctx, call);
          if (password) {
            matches.push({ ...rows(call), edits: [], decline: password });
            continue;
          }
          const algorithm = member.childForFieldName('attribute');
          if (!algorithm) {
            matches.push({ ...rows(call), edits: [], decline: 'the attribute name is missing from the parse tree' });
            continue;
          }
          matches.push({
            ...rows(call),
            edits: [{ start: startOffset(ctx, algorithm), end: endOffset(ctx, algorithm), text: 'sha256' }],
          });
          continue;
        }

        if (callee === 'hashlib.new') {
          const first = args?.namedChildren.find((child) => child.type !== 'keyword_argument' && child.type !== 'comment');
          if (!first || !isPlainString(first) || !WEAK_DIGEST.test(stringValue(ctx, first).toLowerCase())) {
            matches.push({ ...rows(call), edits: [], decline: 'hashlib.new is called with an algorithm this recipe cannot read as a literal' });
            continue;
          }
          const password = passwordRefusal(ctx, call);
          if (password) {
            matches.push({ ...rows(call), edits: [], decline: password });
            continue;
          }
          const quote = text(ctx, first)[0] ?? '"';
          matches.push({
            ...rows(call),
            edits: [{ start: startOffset(ctx, first), end: endOffset(ctx, first), text: `${quote}sha256${quote}` }],
          });
          continue;
        }

        // `DES.new` names the weak primitive in the receiver, and
        // `Crypto.Hash.MD5.new` names it in the last segment of the receiver.
        const names = [member?.childForFieldName('attribute')?.text ?? '', (member?.childForFieldName('object')?.text ?? '').split('.').pop() ?? ''];
        if (names.some((candidate) => LEGACY_CONSTRUCTOR.test(candidate))) {
          matches.push({
            ...rows(call),
            edits: [],
            decline: `${callee} needs an algorithm migration — key size, mode and IV handling all change — and a rename would not be one`,
          });
        }
        continue;
      }

      // JavaScript and TypeScript: createHash / createHmac with a literal name.
      if (/(^|\.)(createHash|createHmac)$/.test(callee)) {
        const first = args?.namedChildren.find((child) => child.type !== 'comment');
        if (!first) {
          matches.push({ ...rows(call), edits: [], decline: 'the call has no algorithm argument' });
          continue;
        }
        if (!isPlainString(first)) {
          matches.push({ ...rows(call), edits: [], decline: 'the algorithm is not a string literal, so the replacement cannot be chosen without running the code' });
          continue;
        }
        if (!WEAK_DIGEST.test(stringValue(ctx, first).toLowerCase())) {
          // A readable, non-weak algorithm is a correct call, not a site.
          continue;
        }
        const password = passwordRefusal(ctx, call);
        if (password) {
          matches.push({ ...rows(call), edits: [], decline: password });
          continue;
        }
        const quote = text(ctx, first)[0] ?? "'";
        matches.push({
          ...rows(call),
          edits: [{ start: startOffset(ctx, first), end: endOffset(ctx, first), text: `${quote}sha256${quote}` }],
        });
      }
    }

    return matches;
  },
};
