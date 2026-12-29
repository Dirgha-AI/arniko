/**
 * Kotlin extractor contract.
 *
 * The same shape the Bash and Lua suites pin: one tree-sitter pass produces
 * functions, calls, assignments, returns, control, sinks, routes and sources,
 * and a file with a syntax error is reported as a parse error rather than as an
 * empty analysis.
 */

import { describe, expect, it } from 'vitest';
import { LANG_EXTENSIONS, langOf } from '../../../src/graph/languages.js';
import { parseKotlinFile } from '../../../src/graph/parse/kotlin.js';

const WORKER = `package com.acme

import java.io.FileOutputStream
import java.sql.DriverManager
import com.acme.util.shellout

class Worker(private val name: String) {
    private val stmt = DriverManager.getConnection("jdbc:x").createStatement()
    var target: String = ""

    fun run(cmd: String): String {
        target = cmd
        if (cmd.isEmpty()) {
            Runtime.getRuntime().exec(cmd)
        }
        for (item in listOf(cmd)) {
            FileOutputStream(item).use { it.write(1) }
        }
        return "done:" + cmd
    }

    fun query(): Any = stmt.executeQuery("SELECT * FROM t WHERE n = '\$name'")
}

fun main(args: Array<String>) {
    Worker("x").run(args[0])
}
`;

const BROKEN = `package com.acme

class Broken {
    fun oops(cmd: String) {
        Runtime.getRuntime().exec(cmd
    }
}
`;

const LAMBDA = `package com.acme

class Handler {
    fun install(cmd: String) {
        listOf(cmd).forEach { item -> Runtime.getRuntime().exec(item) }
    }
}
`;

describe('Kotlin extractor contract', () => {
  it('registers .kt and .kts under the kt language', () => {
    expect(langOf('src/main/kotlin/App.kt')).toBe('kt');
    expect(langOf('build.gradle.kts')).toBe('kt');
    expect([...LANG_EXTENSIONS.kt].sort()).toEqual(['.kt', '.kts']);
  });

  it('records package, imports, classes and functions from the AST', async () => {
    const parsed = await parseKotlinFile('src/main/kotlin/Worker.kt', WORKER);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('kt');
    expect(parsed.pkg).toBe('com.acme');
    expect(parsed.classes.map((entry) => entry.name)).toEqual(['Worker']);
    expect(parsed.imports.map((entry) => `${entry.source}:${entry.names[0]?.imported}`)).toEqual([
      'java.io:FileOutputStream',
      'java.sql:DriverManager',
      'com.acme.util:shellout',
    ]);
    expect(parsed.functions.map((fn) => fn.qname)).toEqual([
      '__module',
      'Worker.run',
      'Worker.run.<lambda@L17>',
      'Worker.query',
      'main',
    ]);
    const main = parsed.functions.find((fn) => fn.qname === 'main');
    expect(parsed.sources).toContainEqual({
      func: main?.id,
      kind: 'cli',
      root: 'main(args: Array<String>)',
      line: main?.startLine,
    });
  });

  it('records calls, constructors, assignments, returns and control', async () => {
    const parsed = await parseKotlinFile('src/main/kotlin/Worker.kt', WORKER);
    const callees = parsed.calls.map((call) => call.calleeText);
    expect(callees).toContain('Runtime.getRuntime.exec');
    expect(callees).toContain('new FileOutputStream');
    expect(callees).toContain('stmt.executeQuery');
    expect(callees).toContain('new Worker');
    const write = parsed.assigns.find((entry) => entry.target.endsWith('target') && entry.line > 10);
    expect(write?.value.refs.some((ref) => ref.endsWith('::cmd'))).toBe(true);
    const ret = parsed.returns.find((entry) => entry.line === 19);
    expect(ret?.value.built).toBe(true);
    expect(ret?.value.refs.some((ref) => ref.endsWith('::cmd'))).toBe(true);
    expect(parsed.control.some((entry) => entry.kind === 'branch')).toBe(true);
    expect(parsed.control.some((entry) => entry.kind === 'loop')).toBe(true);
    expect(parsed.control.some((entry) => entry.kind === 'seq')).toBe(true);
  });

  it('maps Kotlin sinks to the shared sink table', async () => {
    const parsed = await parseKotlinFile('src/main/kotlin/Worker.kt', WORKER);
    const kinds = parsed.sinks.map((sink) => sink.kind);
    expect(kinds).toContain('command_exec');
    expect(kinds).toContain('fs_write');
    const sql = parsed.sinks.find((sink) => sink.text === 'stmt.executeQuery');
    expect(sql?.dynamic).toBe(true);
    expect(sql?.args.built).toBe(true);
    expect(sql?.args.refs.some((ref) => ref.endsWith('::name'))).toBe(true);
    expect(parsed.sinks.filter((sink) => sink.kind === 'fs_write')).toHaveLength(1);
  });

  it('records a lambda as a callback of its enclosing function', async () => {
    const parsed = await parseKotlinFile('src/main/kotlin/Handler.kt', LAMBDA);
    expect(parsed.callbacks).toHaveLength(1);
    const callback = parsed.callbacks[0];
    expect(parsed.functions.some((fn) => fn.id === callback?.caller && fn.qname === 'Handler.install')).toBe(true);
    expect(parsed.functions.some((fn) => fn.id === callback?.callee && fn.name.includes('<lambda@L'))).toBe(true);
    expect(parsed.sinks.some((sink) => sink.kind === 'command_exec')).toBe(true);
  });

  it('marks a file with a syntax error as a parse error', async () => {
    const parsed = await parseKotlinFile('src/main/kotlin/Broken.kt', BROKEN);
    expect(parsed.parseError).toBe('syntax errors present');
  });
});
