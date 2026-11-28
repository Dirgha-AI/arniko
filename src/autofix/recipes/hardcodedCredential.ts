/**
 * Hardcoded credential (CWE-798).
 *
 * The patch removes the literal from the source and puts an environment read in
 * its place: `os.environ["ARNIKO_DB_PASSWORD"]` in Python, and
 * `process.env.ARNIKO_DB_PASSWORD` in JavaScript. The name comes from the
 * variable, so two runs over the same file produce the same patch.
 *
 * Every patch of this kind carries a follow-up that no parser can perform: the
 * operator has to set the variable, and rotate the value. The patch records the
 * name in `requiresEnvironmentVariable` so a caller can print the instruction
 * rather than leaving a service that starts with an undefined password.
 *
 * It refuses four shapes: a value that is not a plain literal (interpolation or
 * concatenation is not a secret this recipe can see), a literal that already
 * reads as a placeholder, a name with no derivable variable, and two literals
 * that would land on one variable name — which would quietly give both secrets
 * the same value.
 */

import {
  endOffset,
  environmentNameFrom,
  importOsEdit,
  importsOs,
  isPlainString,
  startOffset,
  stringValue,
  text,
  walk,
} from './nodes.js';
import type { AutofixRecipe, Edit, RecipeContext, RecipeMatch } from '../types.js';
import type { TsNodeLike } from '../types.js';

const CREDENTIAL_NAME =
  /(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key)/i;
const PLACEHOLDER =
  /(example|placeholder|dummy|sample|change[-_]?me|your[-_]|xxxx|<|redacted|fake|test[-_]?only|not[-_]?a[-_]?secret)/i;

interface Candidate {
  /** The node whose text becomes the environment read. */
  value: TsNodeLike;
  /** The name the environment variable is derived from. */
  name: string;
  startRow: number;
  endRow: number;
  /** Set when the site cannot be patched; the sentence says why. */
  decline?: string;
}

function rowsOf(node: TsNodeLike): { startRow: number; endRow: number } {
  return { startRow: node.startPosition.row, endRow: node.endPosition.row };
}

function nameOfLeft(left: TsNodeLike | null, ctx: RecipeContext): string | null {
  if (!left) return null;
  if (left.type === 'identifier' || left.type === 'property_identifier') return left.text;
  if (left.type === 'attribute') return left.childForFieldName('attribute')?.text ?? null;
  if (left.type === 'member_expression') return left.childForFieldName('property')?.text ?? null;
  if (left.type === 'string') return stringValue(ctx, left);
  return null;
}

function candidatesIn(ctx: RecipeContext): Candidate[] {
  const found: Candidate[] = [];

  const consider = (nameNode: TsNodeLike | null, valueNode: TsNodeLike | null, left: TsNodeLike | null): void => {
    if (!nameNode || !valueNode) return;
    const name = nameOfLeft(nameNode, ctx) ?? nameOfLeft(left, ctx);
    if (!name || !CREDENTIAL_NAME.test(name)) return;
    const at = rowsOf(valueNode);

    if (!isPlainString(valueNode)) {
      // An f-string or a concatenation is still a literal in the source, and the
      // secret is in it. Anything else — an environment read, a function call,
      // another variable — is already not a literal, so there is no site here.
      const assemblesLiteral =
        valueNode.type === 'string' ||
        valueNode.type === 'template_string' ||
        (valueNode.type === 'binary_operator' && valueNode.children.some((child) => child.type === 'string'));
      if (assemblesLiteral) {
        found.push({ value: valueNode, name, ...at, decline: 'the value is assembled from literals at run time, so the secret cannot be lifted out without deciding how the rest of the expression keeps working' });
      }
      return;
    }
    const literal = stringValue(ctx, valueNode);
    if (literal.length < 6) {
      found.push({ value: valueNode, name, ...at, decline: `the literal is ${literal.length} characters, shorter than the six the rule requires; it is not this finding's secret` });
      return;
    }
    if (PLACEHOLDER.test(literal)) {
      found.push({ value: valueNode, name, ...at, decline: 'the literal already reads as a placeholder or example value, so there is nothing to remove' });
      return;
    }
    if (environmentNameFrom(name) === null) {
      found.push({ value: valueNode, name, ...at, decline: `"${name}" does not yield a usable environment variable name` });
      return;
    }
    found.push({ value: valueNode, name, ...at });
  };

  walk(ctx.root, (node) => {
    if (ctx.language === 'py') {
      if (node.type !== 'assignment') return;
      const left = node.childForFieldName('left');
      const right = node.childForFieldName('right');
      if (!left || !right) return;
      if (!['identifier', 'attribute'].includes(left.type)) {
        if (CREDENTIAL_NAME.test(text(ctx, left))) {
          found.push({ value: right, name: text(ctx, left), ...rowsOf(right), decline: 'the assignment target is not a name or an attribute, so there is no variable to read from the environment' });
        }
        return;
      }
      consider(left, right, left);
      return;
    }

    if (node.type === 'variable_declarator') {
      consider(node.childForFieldName('name'), node.childForFieldName('value'), null);
      return;
    }
    if (node.type === 'assignment_expression') {
      const left = node.childForFieldName('left');
      consider(left, node.childForFieldName('right'), left);
      return;
    }
    if (node.type === 'pair') {
      consider(node.childForFieldName('key'), node.childForFieldName('value'), null);
    }
  });

  return found;
}

export const hardcodedCredentialRecipe: AutofixRecipe = {
  id: 'arniko.autofix.hardcoded-credential',
  title: 'Replace a literal secret with an environment read',
  class: 'hardcoded-credential',
  target: {
    ruleIdPrefixes: ['arniko.hardcoded-credentials', 'benchmark.hardcoded'],
    cwes: ['798', '259', '321'],
  },
  languages: ['py', 'js', 'ts'],
  rationale:
    'The literal is replaced by os.environ[...] in Python and process.env.X in JavaScript, named after the variable. The operator then sets the variable and rotates the old value.',

  visit(ctx: RecipeContext): RecipeMatch[] {
    const candidates = candidatesIn(ctx);

    // Two literals that map to one variable name would receive one value at run
    // time. That is a silent change of behaviour, so both are refused.
    const byEnvironment = new Map<string, Candidate[]>();
    for (const candidate of candidates) {
      if (candidate.decline) continue;
      const name = environmentNameFrom(candidate.name);
      if (!name) continue;
      const bucket = byEnvironment.get(name) ?? [];
      bucket.push(candidate);
      byEnvironment.set(name, bucket);
    }
    for (const [name, bucket] of byEnvironment) {
      if (bucket.length < 2) continue;
      for (const candidate of bucket) {
        candidate.decline = `${bucket.length} literals in this file map to ${name}, so one environment read would give them all the same value`;
      }
    }

    const matches: RecipeMatch[] = [];
    let importAdded = false;

    for (const candidate of candidates) {
      const at = { startRow: candidate.startRow, endRow: candidate.endRow };
      if (candidate.decline) {
        matches.push({ ...at, edits: [], decline: candidate.decline });
        continue;
      }
      const name = environmentNameFrom(candidate.name);
      if (!name) continue;

      const edits: Edit[] = [
        {
          start: startOffset(ctx, candidate.value),
          end: endOffset(ctx, candidate.value),
          text: ctx.language === 'py' ? `os.environ["${name}"]` : `process.env.${name}`,
        },
      ];
      if (ctx.language === 'py' && !importsOs(ctx) && !importAdded) {
        edits.push(importOsEdit(ctx));
        importAdded = true;
      }
      matches.push({ ...at, edits, note: { requiresEnvironmentVariable: name } });
    }

    return matches;
  },
};
