/**
 * No Arniko code may hand a command line to a shell.
 *
 * A scanner target, a repository URL and an operator-supplied path all reach a
 * child process. `spawn`/`execFile` with an argument array keeps those values as
 * arguments; `exec`, `execSync` and `shell: true` re-parse one string, so a
 * semicolon or `$()` in the value becomes a command. This test reads the syntax
 * tree rather than the text, so a comment or a documentation string that names
 * the unsafe form is not mistaken for the form itself.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import * as ts from 'typescript';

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

function isRequireChildProcess(node: ts.Node): boolean {
  return (
    ts.isCallExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === 'require' &&
    node.arguments.length === 1 &&
    ts.isStringLiteral(node.arguments[0]!) &&
    isChildProcess(node.arguments[0]!.text)
  );
}

function unsafeCalls(file: string): string[] {
  const text = readFileSync(file, 'utf8');
  // Cheap filter before the parser: almost every module has neither a child
  // process nor a `shell` option, and building a syntax tree for it is wasted.
  if (!text.includes('child_process') && !/\bshell\b/.test(text)) return [];
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const offenders: string[] = [];

  const visit = (node: ts.Node): void => {
    if (
      ts.isImportDeclaration(node) &&
      ts.isStringLiteral(node.moduleSpecifier) &&
      isChildProcess(node.moduleSpecifier.text)
    ) {
      const bindings = node.importClause?.namedBindings;
      if (bindings && ts.isNamedImports(bindings)) {
        for (const element of bindings.elements) {
          if (UNSAFE.has(element.propertyName?.text ?? element.name.text)) {
            offenders.push(`imports ${element.name.text} from child_process`);
          }
        }
      }
    }

    // const { exec } = require('child_process')
    if (ts.isVariableDeclaration(node) && node.initializer && isRequireChildProcess(node.initializer)) {
      if (ts.isObjectBindingPattern(node.name)) {
        for (const element of node.name.elements) {
          if (ts.isIdentifier(element.name) && UNSAFE.has(element.name.text)) {
            offenders.push(`destructures ${element.name.text} from child_process`);
          }
        }
      }
    }

    // require('child_process').exec(...)
    if (ts.isPropertyAccessExpression(node) && isRequireChildProcess(node.expression) && UNSAFE.has(node.name.text)) {
      offenders.push(`calls require('child_process').${node.name.text}`);
    }

    // { shell: true }
    if (
      ts.isPropertyAssignment(node) &&
      (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name)) &&
      node.name.text === 'shell' &&
      node.initializer.kind === ts.SyntaxKind.TrueKeyword
    ) {
      offenders.push('sets shell: true');
    }

    ts.forEachChild(node, visit);
  };

  visit(source);
  return offenders;
}

describe('child processes', () => {
  it('never runs a command through a shell', () => {
    const offenders = sources(SRC)
      .map((file) => ({ file, problems: unsafeCalls(file) }))
      .filter((entry) => entry.problems.length > 0)
      .map((entry) => `${entry.file}: ${entry.problems.join(', ')}`);

    expect(offenders).toEqual([]);
  });

  it('finds the tree it is meant to check', () => {
    expect(sources(SRC).length).toBeGreaterThan(100);
  });
});
