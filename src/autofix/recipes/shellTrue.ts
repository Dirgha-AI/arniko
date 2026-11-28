/**
 * Shell invocation (CWE-78).
 *
 * `shell=True` is removed when, and only when, the command is already an
 * argument list. A list plus a shell buys nothing: the list is joined into a
 * string and handed to `/bin/sh`, so removing the flag makes the call pass the
 * list straight to the program. Same arguments, same program, no shell in
 * between. That site is unambiguous.
 *
 * A string command is not. `subprocess.run(f"git log {ref}", shell=True)` needs a
 * split into `["git", "log", ref]`, and whether the split is correct depends on
 * whether the string relies on a pipe, a glob or a variable expansion the shell
 * was doing. This recipe refuses those sites and says which one it is, because
 * a wrong split changes behaviour silently and a right one needs the author.
 *
 * The JavaScript side is the same decision in a different syntax: `exec` takes a
 * string by definition and is refused, and `spawn`/`execFile` with an argument
 * array and `shell: true` is fixed.
 */

import { argumentsOf, calleeText, callsOf, isSequenceLiteral, keywordArguments, optionsOf, removalRangeFor, text } from './nodes.js';
import type { AutofixRecipe, RecipeContext, RecipeMatch } from '../types.js';

const SUBPROCESS = /^subprocess\.(run|call|check_call|check_output|Popen)$/;
const OS_SHELL = /^(os\.system|os\.popen)$/;
const JS_SPAWN = /(^|\.)(spawn|spawnSync|execFile|execFileSync)$/;
const JS_EXEC = /(^|\.)(exec|execSync)$/;

function rows(node: { startPosition: { row: number }; endPosition: { row: number } }): { startRow: number; endRow: number } {
  return { startRow: node.startPosition.row, endRow: node.endPosition.row };
}

export const shellTrueRecipe: AutofixRecipe = {
  id: 'arniko.autofix.shell-true',
  title: 'Drop shell=True where the command is already an argument list',
  class: 'shell-injection',
  target: {
    ruleIdPrefixes: ['arniko.command-injection', 'benchmark.command-injection'],
    cwes: ['78', '77'],
  },
  languages: ['py', 'js', 'ts'],
  rationale:
    'The shell=True keyword is removed from a call that already passes a list of arguments, so the program receives the same arguments with no shell in between.',

  visit(ctx: RecipeContext): RecipeMatch[] {
    const matches: RecipeMatch[] = [];

    for (const call of callsOf(ctx)) {
      const callee = calleeText(ctx, call);
      const args = argumentsOf(call);

      if (ctx.language === 'py') {
        if (OS_SHELL.test(callee)) {
          matches.push({
            ...rows(call),
            edits: [],
            decline: `${callee} always goes through /bin/sh; the replacement is an argument list through subprocess, which changes the call's shape and belongs to the author`,
          });
          continue;
        }
        if (!SUBPROCESS.test(callee)) continue;

        const shell = keywordArguments(args).find((argument) => argument.name === 'shell');
        if (!shell) continue;
        const value = text(ctx, shell.value);
        if (value !== 'True') {
          matches.push({ ...rows(call), edits: [], decline: `shell=${value} is not the literal True, so the finding and the code disagree` });
          continue;
        }
        const command = args?.namedChildren.find((child) => child.type !== 'keyword_argument' && child.type !== 'comment');
        if (!isSequenceLiteral(command)) {
          matches.push({
            ...rows(call),
            edits: [],
            decline: 'the command is a string or a variable, not an argument list; removing shell=True would need a split into arguments, and whether that split is correct depends on the shell features the string relies on',
          });
          continue;
        }
        const removal = removalRangeFor(ctx, shell.node);
        if (!removal) {
          matches.push({ ...rows(call), edits: [], decline: 'the keyword argument could not be located in the argument list' });
          continue;
        }
        matches.push({ ...rows(call), edits: [removal] });
        continue;
      }

      if (JS_EXEC.test(callee)) {
        const options = optionsOf(ctx, args);
        const shell = options.find((option) => option.name === 'shell');
        if (!shell) continue;
        matches.push({
          ...rows(call),
          edits: [],
          decline: `${callee} takes a command string, so removing the shell means rebuilding the call around an argument array; this recipe will not guess where the argument boundaries are`,
        });
        continue;
      }

      if (!JS_SPAWN.test(callee)) continue;
      const options = optionsOf(ctx, args);
      const shell = options.find((option) => option.name === 'shell');
      if (!shell) continue;
      if (text(ctx, shell.value) !== 'true') {
        matches.push({ ...rows(call), edits: [], decline: `shell: ${text(ctx, shell.value)} is not the literal true, so the finding and the code disagree` });
        continue;
      }
      // `spawn(file, args, options)` names the program in the first argument and
      // the argument array in the second, so the array has to be found anywhere
      // in the list rather than assumed to be first.
      const hasArgumentArray = (args?.namedChildren ?? []).some((child) => isSequenceLiteral(child));
      if (!hasArgumentArray) {
        matches.push({
          ...rows(call),
          edits: [],
          decline: 'the command is not an argument array, so removing shell: true would need a split into arguments this recipe cannot justify',
        });
        continue;
      }
      // An options object holding only this key leaves `{}` behind when the key
      // is cut out, so the whole argument goes instead.
      const optionsObject = shell.node.parent;
      const onlyMember = options.length === 1 && optionsObject?.type === 'object' && optionsObject.namedChildren.length === 1;
      const removal = onlyMember && optionsObject ? removalRangeFor(ctx, optionsObject) : removalRangeFor(ctx, shell.node);
      if (!removal) {
        matches.push({ ...rows(call), edits: [], decline: 'the shell option could not be located in the options object' });
        continue;
      }
      matches.push({ ...rows(call), edits: [removal] });
    }

    return matches;
  },
};