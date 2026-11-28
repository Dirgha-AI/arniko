/**
 * Insecure temporary file (CWE-377).
 *
 * `tempfile.mktemp()` returns a name and creates nothing, so between the call
 * and the open any other process can take the path. `mkstemp()` creates the file
 * and returns the descriptor, which is what closes the race.
 *
 * The swap is not a rename: `mkstemp` returns two values, where `mktemp`
 * returned one. This recipe rewrites the statement around it — the target gains
 * a name for the descriptor, and the descriptor is closed on the next line — so
 * the rest of the function still reads `path` exactly as before. Two conditions
 * make that rewrite unambiguous, and it refuses when either fails:
 *
 * - The result is assigned to a plain name. `obj.path = mktemp()` and
 *   `a[name] = mktemp()` have no place to put the second return value.
 * - The assignment is its own statement, so the close can follow it.
 *
 * A fixed path under `/tmp` is refused too. Replacing it changes how the file is
 * opened, and the caller's open call is outside what this recipe addresses.
 */

import { endOffset, importOsEdit, importsOs, startOffset, text, walk } from './nodes.js';
import { indentationAt } from '../source.js';
import type { AutofixRecipe, Edit, RecipeContext, RecipeMatch } from '../types.js';

const MKTEMP = /^tempfile\.mktemp$/;
const FIXED_TMP_PATH = /^["'][/\\]?tmp[/\\]/;

function rows(node: { startPosition: { row: number }; endPosition: { row: number } }): { startRow: number; endRow: number } {
  return { startRow: node.startPosition.row, endRow: node.endPosition.row };
}

export const tempFileRecipe: AutofixRecipe = {
  id: 'arniko.autofix.insecure-temp-file',
  title: 'Replace tempfile.mktemp with tempfile.mkstemp',
  class: 'insecure-temp-file',
  target: {
    ruleIdPrefixes: ['arniko.insecure-temp', 'arniko.temp-file'],
    cwes: ['377'],
  },
  languages: ['py'],
  rationale:
    'tempfile.mktemp becomes tempfile.mkstemp, the path keeps its name, the descriptor is closed on the next line, and import os is added when the module lacks it.',

  visit(ctx: RecipeContext): RecipeMatch[] {
    const matches: RecipeMatch[] = [];
    const usesDescriptorName = /\b_arniko_fd\b/.test(ctx.text);

    let sawMktemp = false;

    walk(ctx.root, (node) => {
      if (node.type !== 'call') return;
      const callee = node.childForFieldName('function');
      const calleeName = callee?.type === 'attribute' ? text(ctx, callee) : '';
      if (!MKTEMP.test(calleeName)) return;
      sawMktemp = true;

      if (usesDescriptorName) {
        matches.push({
          ...rows(node),
          edits: [],
          decline: 'the file already uses the name _arniko_fd, so the descriptor this recipe would add could collide with it',
        });
        return;
      }

      const assignment = node.parent;
      if (!assignment || assignment.type !== 'assignment' || assignment.childForFieldName('right')?.id !== node.id) {
        matches.push({
          ...rows(node),
          edits: [],
          decline: 'tempfile.mktemp is not the whole right-hand side of an assignment, so there is nowhere to put the file descriptor mkstemp returns',
        });
        return;
      }
      const left = assignment.childForFieldName('left');
      if (!left || left.type !== 'identifier') {
        matches.push({
          ...rows(node),
          edits: [],
          decline: 'the result is assigned to a target that is not a plain name, so it cannot take a second value',
        });
        return;
      }
      const statement = assignment.parent;
      if (!statement || statement.type !== 'expression_statement') {
        matches.push({
          ...rows(node),
          edits: [],
          decline: 'the assignment is not its own statement, so the close for the descriptor cannot be placed after it',
        });
        return;
      }
      // `if ready: path = tempfile.mktemp()` is one row holding two statements.
      // A close inserted after it would run outside the guard and name a
      // descriptor that does not exist on the false branch.
      const indent = indentationAt(ctx.text, startOffset(ctx, statement));
      if (indent.length !== statement.startPosition.column) {
        matches.push({
          ...rows(node),
          edits: [],
          decline: 'the assignment shares its line with another statement, so a close placed after it would leave the block it belongs to',
        });
        return;
      }

      const member = callee?.childForFieldName('attribute');
      if (!member) {
        matches.push({ ...rows(node), edits: [], decline: 'the attribute name is missing from the parse tree' });
        return;
      }

      const edits: Edit[] = [
        { start: startOffset(ctx, member), end: endOffset(ctx, member), text: 'mkstemp' },
        { start: startOffset(ctx, left), end: endOffset(ctx, left), text: `_arniko_fd, ${text(ctx, left)}` },
      ];

      edits.push({
        start: endOffset(ctx, statement),
        end: endOffset(ctx, statement),
        text: `\n${indent}os.close(_arniko_fd)`,
      });
      if (!importsOs(ctx)) edits.push(importOsEdit(ctx));

      matches.push({ ...rows(node), edits });
    });

    if (!sawMktemp) {
      // A literal path under /tmp is the other shape this class reports. It is
      // not repairable here, and saying so is better than matching nothing.
      walk(ctx.root, (node) => {
        if (node.type !== 'string' || node.startPosition.row !== ctx.line - 1) return;
        if (!FIXED_TMP_PATH.test(text(ctx, node))) return;
        matches.push({
          ...rows(node),
          edits: [],
          decline: 'the temporary file is a fixed path under /tmp; replacing it means changing how the caller opens the file, which is outside this statement',
        });
      });
    }

    return matches;
  },
};
