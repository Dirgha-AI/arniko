/**
 * The plugin contract, held against the defect class it exists to prevent.
 *
 * The rule under test: a plugin that reports nothing after reading nothing has
 * not found the tree clean. Each case here is one way a plugin could otherwise
 * answer from a value it never read, or look identical to a plugin that ran.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { FileSet } from '../../src/extensions/files.js';
import {
  defineCheck,
  evaluatePlugin,
  IncompatibleSdkError,
  loadPlugin,
  PluginLoadError,
} from '../../src/extensions/plugin.js';
import type { PluginDefinition } from '../../src/extensions/types.js';

const temporary: string[] = [];

async function tree(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-plugin-'));
  temporary.push(directory);
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(directory, relative);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content, 'utf8');
  }
  return directory;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

function plugin(overrides: Partial<PluginDefinition> = {}): PluginDefinition {
  return defineCheck({
    id: 'acme/tenant-in-log',
    name: 'Tenant id written to the log',
    severity: 'medium',
    sdk: '^1.0.0',
    async run(ctx) {
      for (const file of await ctx.files.glob('**/*.ts')) {
        const lines = (await ctx.files.read(file)).split('\n');
        lines.forEach((line, index) => {
          if (line.includes('log.') && line.includes('tenantId')) {
            ctx.report({ file, line: index + 1, evidence: line.trim() });
          }
        });
      }
    },
    ...overrides,
  });
}

describe('defineCheck', () => {
  it('returns the definition it validated', () => {
    expect(plugin().id).toBe('acme/tenant-in-log');
  });

  it('refuses a definition with no sdk range', () => {
    expect(() =>
      defineCheck({ id: 'acme/x', name: 'x', severity: 'low', run: async () => undefined } as unknown as PluginDefinition)
    ).toThrow(PluginLoadError);
  });

  it('refuses a plugin written against another SDK major', () => {
    expect(() => plugin({ sdk: '^2.0.0' })).toThrow(IncompatibleSdkError);
  });

  it('refuses a range nobody can read instead of never running the check', () => {
    expect(() => plugin({ sdk: 'next' })).toThrow(IncompatibleSdkError);
  });
});

describe('evaluatePlugin', () => {
  it('reports the finding at the line it read', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\nlog.info({ tenantId });\n' });
    const outcome = await evaluatePlugin(plugin(), new FileSet(root));

    expect(outcome.status).toBe('completed');
    expect(outcome.findings).toHaveLength(1);
    expect(outcome.findings[0]?.location).toEqual({ file: 'src/log.ts', line: 2 });
    expect(outcome.findings[0]?.ruleId).toBe('acme/tenant-in-log');
    expect(outcome.examined.files).toBe(1);
  });

  it('fails a plugin that reports nothing without reading anything', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\n' });
    const quiet = plugin({ run: async () => undefined });
    const outcome = await evaluatePlugin(quiet, new FileSet(root));

    expect(outcome.status).toBe('failed');
    expect(outcome.reason).toContain('did not look');
    expect(outcome.findings).toEqual([]);
  });

  it('accepts a clean answer from a plugin that read the tree', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\n' });
    const outcome = await evaluatePlugin(plugin(), new FileSet(root));

    expect(outcome.status).toBe('completed');
    expect(outcome.findings).toEqual([]);
    expect(outcome.examined.files).toBe(1);
  });

  it('skips a plugin whose own globs matched nothing, naming them', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\n' });
    const rustOnly = plugin({
      async run(ctx) {
        for (const file of await ctx.files.glob('**/*.rs')) await ctx.files.read(file);
      },
    });
    const outcome = await evaluatePlugin(rustOnly, new FileSet(root));

    expect(outcome.status).toBe('skipped');
    expect(outcome.reason).toContain('**/*.rs');
  });

  it('fails a plugin that only asked whether files exist and reported nothing', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\n' });
    const peek = plugin({
      async run(ctx) {
        const exists = await ctx.files.exists('src/log.ts');
        ctx.log(`exists: ${exists}`);
      },
    });
    const outcome = await evaluatePlugin(peek, new FileSet(root));

    expect(outcome.status).toBe('failed');
    expect(outcome.reason).toContain('did not look');
  });

  it('fails a plugin that reports a file it never read', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\n' });
    const invented = plugin({
      async run(ctx) {
        await ctx.files.read('src/log.ts');
        ctx.report({ file: 'src/other.ts', line: 9 });
      },
    });
    const outcome = await evaluatePlugin(invented, new FileSet(root));

    expect(outcome.status).toBe('failed');
    expect(outcome.reason).toContain('never read');
  });

  it('fails a plugin that reports a finding with no line', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\n' });
    const careless = plugin({
      async run(ctx) {
        await ctx.files.read('src/log.ts');
        ctx.report({ file: 'src/log.ts' } as never);
      },
    });
    const outcome = await evaluatePlugin(careless, new FileSet(root));

    expect(outcome.status).toBe('failed');
    expect(outcome.reason).toContain('positive line number');
  });

  it('fails a plugin that reports a line past the end of the file', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\n' });
    const past = plugin({
      async run(ctx) {
        await ctx.files.read('src/log.ts');
        ctx.report({ file: 'src/log.ts', line: 999 });
      },
    });
    const outcome = await evaluatePlugin(past, new FileSet(root));

    expect(outcome.status).toBe('failed');
    expect(outcome.reason).toContain('2 line(s)');
  });

  it('fails with the message when the plugin throws', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\n' });
    const broken = plugin({
      async run() {
        throw new Error('the AST parser is not installed');
      },
    });
    const outcome = await evaluatePlugin(broken, new FileSet(root));

    expect(outcome.status).toBe('failed');
    expect(outcome.failureKind).toBe('crash');
    expect(outcome.reason).toContain('AST parser is not installed');
  });

  it('fails with a timeout rather than reporting whatever it had', async () => {
    const root = await tree({ 'src/log.ts': 'const a = 1;\n' });
    const slow = plugin({
      async run() {
        await new Promise((resolve) => setTimeout(resolve, 200));
      },
    });
    const outcome = await evaluatePlugin(slow, new FileSet(root), 50);

    expect(outcome.status).toBe('failed');
    expect(outcome.failureKind).toBe('timeout');
  });
});

describe('loadPlugin', () => {
  it('imports a module and validates its default export', async () => {
    const root = await tree({
      'check.mjs': `
        export default {
          id: 'acme/loaded',
          name: 'Loaded check',
          severity: 'low',
          sdk: '>=1.0.0 <2.0.0',
          run: async () => undefined,
        };
      `,
    });
    const loaded = await loadPlugin(path.join(root, 'check.mjs'));
    expect(loaded.id).toBe('acme/loaded');
  });

  it('reports a module that exports nothing usable', async () => {
    const root = await tree({ 'check.mjs': 'export const notADefault = 1;\n' });
    await expect(loadPlugin(path.join(root, 'check.mjs'))).rejects.toBeInstanceOf(PluginLoadError);
  });

  it('reports a module that does not import', async () => {
    const root = await tree({ 'check.mjs': 'throw new Error("boom");\n' });
    await expect(loadPlugin(path.join(root, 'check.mjs'))).rejects.toThrow(/could not be imported/);
  });

  it('refuses a plugin whose declared range excludes this SDK', async () => {
    const root = await tree({
      'check.mjs': `export default { id: 'acme/old', name: 'Old', severity: 'low', sdk: '0.9.0', run: async () => undefined };`,
    });
    await expect(loadPlugin(path.join(root, 'check.mjs'))).rejects.toBeInstanceOf(IncompatibleSdkError);
  });
});
