/**
 * No Arniko code may hand a command line to a shell.
 *
 * A scanner target, a repository URL and an operator-supplied path all reach a
 * child process. `spawn`/`execFile` with an argument array keeps those values as
 * arguments; `exec`, `execSync` and `shell: true` re-parse one string, so a
 * semicolon or `$()` in the value becomes a command. This test reads the syntax
 * tree rather than the text, so a comment or a documentation string that names
 * the unsafe form is not mistaken for the form itself.
 *
 * The tree comes from the same tree-sitter parser the product analyses code
 * with: the TypeScript compiler no longer ships a JavaScript API (major 7), and
 * the repository already has a grammar for every language it reads.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { getParser, type TsNode, type TsParser } from '../../src/graph/languages.js';

const SRC = fileURLToPath(new URL('../../src', import.meta.url));
const UNSAFE = new Set(['exec', 'execSync']);

function sources(directory: string, found: string[] = []): string[] {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist') continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) sources(path, found);
    else if (entry.isFile() && entry.name.endsWith('.ts')) found.push(path);
  }
  return found;
}

function isChildProcess(moduleName: string): boolean {
  return moduleName === 'child_process' || moduleName === 'node:child_process';
}

/** The value of a string literal node, without its quotes; null for anything else. */
function stringValue(node: TsNode | null | undefined): string | null {
  if (!node || (node.type !== 'string' && node.type !== 'template_string')) return null;
  return node.text.replace(/^['"`]|['"`]$/g, '');
}

/** `require('child_process')` or `require('node:child_process')`. */
function isRequireChildProcess(node: TsNode): boolean {
  if (node.type !== 'call_expression') return false;
  const fn = node.childForFieldName('function');
  if (!fn || fn.type !== 'identifier' || fn.text !== 'require') return false;
  const args = node.childForFieldName('arguments');
  return isChildProcess(stringValue(args?.namedChildren[0]) ?? '');
}

/** Every node of a tree, depth first, the starting node included. */
function* walk(node: TsNode): Generator<TsNode> {
  yield node;
  for (const child of node.namedChildren) yield* walk(child);
}

function unsafeCalls(file: string, parser: TsParser): string[] {
  const text = readFileSync(file, 'utf8');
  // Cheap filter before the parser: almost every module has neither a child
  // process nor a `shell` option, and building a syntax tree for it is wasted.
  if (!text.includes('child_process') && !/\bshell\b/.test(text)) return [];
  const tree = parser.parse(text);
  const offenders: string[] = [];

  for (const node of walk(tree.rootNode)) {
    // import { exec } from 'child_process'
    if (node.type === 'import_statement') {
      const source = stringValue(node.childForFieldName('source'));
      if (source === null || !isChildProcess(source)) continue;
      for (const specifier of walk(node)) {
        if (specifier.type !== 'import_specifier') continue;
        const imported = specifier.childForFieldName('name')?.text;
        if (imported && UNSAFE.has(imported)) {
          offenders.push(`imports ${specifier.childForFieldName('alias')?.text ?? imported} from child_process`);
        }
      }
    }

    // const { exec } = require('child_process')
    if (node.type === 'variable_declarator') {
      const value = node.childForFieldName('value');
      const name = node.childForFieldName('name');
      if (!value || !name || name.type !== 'object_pattern' || !isRequireChildProcess(value)) continue;
      for (const element of name.namedChildren) {
        const bound =
          element.type === 'shorthand_property_identifier_pattern'
            ? element.text
            : element.type === 'pair_pattern'
              ? element.childForFieldName('key')?.text
              : undefined;
        if (bound && UNSAFE.has(bound)) offenders.push(`destructures ${bound} from child_process`);
      }
    }

    // require('child_process').exec(...)
    if (node.type === 'member_expression') {
      const object = node.childForFieldName('object');
      const property = node.childForFieldName('property')?.text;
      if (object && property && UNSAFE.has(property) && isRequireChildProcess(object)) {
        offenders.push(`calls require('child_process').${property}`);
      }
    }

    // { shell: true }
    if (node.type === 'pair') {
      const key =
        node.childForFieldName('key')?.type === 'string'
          ? stringValue(node.childForFieldName('key'))
          : node.childForFieldName('key')?.text;
      if (key === 'shell' && node.childForFieldName('value')?.type === 'true') {
        offenders.push('sets shell: true');
      }
    }
  }

  return offenders;
}

describe('child processes', () => {
  it('never runs a command through a shell', async () => {
    const parser = await getParser('ts');
    const offenders = sources(SRC)
      .map((file) => ({ file, problems: unsafeCalls(file, parser) }))
      .filter((entry) => entry.problems.length > 0)
      .map((entry) => `${entry.file}: ${entry.problems.join(', ')}`);

    expect(offenders).toEqual([]);
  }, 120_000);

  it('finds the tree it is meant to check', () => {
    expect(sources(SRC).length).toBeGreaterThan(100);
  });
});
