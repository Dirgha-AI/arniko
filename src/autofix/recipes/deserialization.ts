/**
 * Unsafe deserialisation (CWE-502).
 *
 * Three substitutions are safe and two are not, and the difference is what the
 * replacement accepts:
 *
 * - `yaml.load(s)` becomes `yaml.safe_load(s)`. Same module, same argument; the
 *   difference is that `safe_load` refuses to construct arbitrary Python
 *   objects. A file of plain data reads the same either way.
 * - `unserialize(s)` from node-serialize becomes `JSON.parse(s)`. The library's
 *   extra power is rebuilding functions, which is the vulnerability. A payload
 *   that relied on it stops working, and that is the decision this patch makes.
 * - `pickle.loads` and its family get no patch. The bytes on disk are pickle
 *   bytes, so a data-only parser in the same place fails on every file already
 *   written. Choosing the new format belongs to the application author.
 */

import { calleeText, callsOf, endOffset, startOffset, text, walk } from './nodes.js';
import { containsLine } from '../source.js';
import type { AutofixRecipe, RecipeContext, RecipeMatch } from '../types.js';

const UNSAFE_LOADER = /^(pickle|cPickle|dill|marshal)\.(load|loads)$/;
const YAML_LOAD = /^yaml\.load$/;
const ANY_LOAD = /^[A-Za-z_][A-Za-z0-9_.[\]]*\.load$/;

function rows(call: { startPosition: { row: number }; endPosition: { row: number } }): { startRow: number; endRow: number } {
  return { startRow: call.startPosition.row, endRow: call.endPosition.row };
}

const SERIALIZE_MODULE = 'node-serialize';

/**
 * Names this file binds to node-serialize.
 *
 * `unserialize` is a method name other libraries use too, so the receiver has
 * to be shown to be this module before the call is rewritten. A bare
 * `unserialize(...)` is the rule's own pattern and needs no binding, but a
 * `db.unserialize(blob)` is somebody else's method.
 */
function serializeBindings(ctx: RecipeContext): Set<string> {
  const names = new Set<string>();
  const mentionsModule = (value: string | undefined): boolean =>
    !!value && (value.includes(`'${SERIALIZE_MODULE}'`) || value.includes(`"${SERIALIZE_MODULE}"`));

  walk(ctx.root, (node) => {
    if (node.type === 'variable_declarator') {
      const name = node.childForFieldName('name');
      if (name && mentionsModule(text(ctx, node))) names.add(text(ctx, name));
      return;
    }
    if (node.type === 'import_statement') {
      if (!mentionsModule(text(ctx, node))) return;
      for (const child of node.namedChildren) {
        if (child.type !== 'import_clause') continue;
        for (const part of child.namedChildren) {
          if (part.type === 'identifier') names.add(text(ctx, part));
          if (part.type === 'namespace_import') names.add(text(ctx, part).replace(/^\*\s*as\s*/, ''));
          if (part.type === 'named_imports') {
            for (const specifier of part.namedChildren) {
              const local = specifier.childForFieldName('alias') ?? specifier.childForFieldName('name');
              if (local) names.add(text(ctx, local));
            }
          }
        }
      }
    }
  });
  return names;
}

export const deserializationRecipe: AutofixRecipe = {
  id: 'arniko.autofix.deserialization',
  title: 'Replace an object-rebuilding deserialiser with a data-only one',
  class: 'deserialization',
  target: {
    ruleIdPrefixes: ['arniko.deserialization', 'benchmark.deserialization'],
    cwes: ['502'],
  },
  languages: ['py', 'js', 'ts'],
  rationale:
    'yaml.load becomes yaml.safe_load, and node-serialize unserialize becomes JSON.parse. Both keep the call shape and drop the ability to construct code.',

  visit(ctx: RecipeContext): RecipeMatch[] {
    const matches: RecipeMatch[] = [];
    const bindings = serializeBindings(ctx);

    for (const call of callsOf(ctx)) {
      const callee = calleeText(ctx, call);

      if (YAML_LOAD.test(callee)) {
        const namesLoader = call
          .childForFieldName('arguments')
          ?.namedChildren.some((child) => child.type === 'keyword_argument' && child.childForFieldName('name')?.text === 'Loader');
        if (namesLoader) {
          matches.push({
            ...rows(call),
            edits: [],
            decline: 'yaml.load already names a Loader, and which Loader it names decides the answer; this recipe does not read module state',
          });
          continue;
        }
        const member = call.childForFieldName('function')?.childForFieldName('attribute');
        if (!member) {
          matches.push({ ...rows(call), edits: [], decline: 'the call has no attribute to rename' });
          continue;
        }
        matches.push({
          ...rows(call),
          edits: [{ start: startOffset(ctx, member), end: endOffset(ctx, member), text: 'safe_load' }],
        });
        continue;
      }

      if (UNSAFE_LOADER.test(callee)) {
        matches.push({
          ...rows(call),
          edits: [],
          decline: `${callee} has no drop-in replacement: the stored bytes keep their format, so a data-only parser fails on every existing payload. Choosing the new format belongs to the application`,
        });
        continue;
      }

      if (ANY_LOAD.test(callee) && containsLine(call, ctx.line)) {
        matches.push({
          ...rows(call),
          edits: [],
          decline: `the receiver of .load is not the yaml module (${callee}), so this recipe will not assume what the safe form is`,
        });
        continue;
      }

      if (/(^|\.)unserialize$/.test(callee)) {
        const receiverExpr = callee === 'unserialize' ? null : callee.slice(0, callee.lastIndexOf('.'));
        // `require('node-serialize').unserialize(x)` names the module inline and
        // binds no name at all, so the module check reads the expression too.
        const fromSerialize =
          receiverExpr === null || bindings.has(receiverExpr) || receiverExpr.includes(SERIALIZE_MODULE);
        const receiver = receiverExpr === null ? null : (receiverExpr.split('.').pop() ?? '');
        if (!fromSerialize) {
          matches.push({
            ...rows(call),
            edits: [],
            decline: `${callee} is a method on ${receiver}, which this file does not bind to ${SERIALIZE_MODULE}; other libraries name a method unserialize, and a JSON parser is not their replacement`,
          });
          continue;
        }
        const args = call.childForFieldName('arguments');
        const values = args?.namedChildren.filter((child) => child.type !== 'comment') ?? [];
        const first = values[0];
        if (!first) {
          matches.push({ ...rows(call), edits: [], decline: 'the call has no argument to parse' });
          continue;
        }
        if (values.length > 1) {
          matches.push({ ...rows(call), edits: [], decline: 'unserialize is called with more than one argument, so JSON.parse is not a drop-in' });
          continue;
        }
        matches.push({
          ...rows(call),
          edits: [{ start: startOffset(ctx, call), end: endOffset(ctx, call), text: `JSON.parse(${text(ctx, first)})` }],
        });
      }
    }

    return matches;
  },
};
