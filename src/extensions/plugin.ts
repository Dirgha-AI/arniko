/**
 * The plugin entry point, and the contract it is held to.
 *
 * A plugin is a module whose default export is a check. `defineCheck` validates
 * the shape when the module loads, so a plugin is either well-formed or loudly
 * broken; it can never load as a check that silently does nothing.
 *
 * At run time one rule matters more than the rest: a plugin that reports nothing
 * after reading nothing has not found the tree clean, it has failed to look. That
 * outcome is `failed`, not `completed`, and the reason says so.
 */

import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { redactExcerpt } from '../contract/normalise.js';
import type { Severity } from '../contract/types.js';
import type { ScanFinding } from '../types/index.js';
import { EXTENSION_SDK_VERSION, satisfies } from './compat.js';
import { FileSet } from './files.js';
import { buildFinding } from './engine.js';
import { validatePlugin } from './spec.js';
import type { CheckOutcome, CheckContext, PluginDefinition, PluginFinding } from './types.js';

export class PluginLoadError extends Error {}
export class IncompatibleSdkError extends Error {}

const DEFAULT_TIMEOUT_MS = 30_000;

function compatibility(plugin: PluginDefinition, source: string): void {
  try {
    if (!satisfies(plugin.sdk)) {
      throw new IncompatibleSdkError(
        `${source} declares SDK range '${plugin.sdk}', which does not include this build's ${EXTENSION_SDK_VERSION}`
      );
    }
  } catch (error) {
    if (error instanceof IncompatibleSdkError) throw error;
    throw new IncompatibleSdkError(
      `${source} declares SDK range '${plugin.sdk}', which cannot be read: ${
        error instanceof Error ? error.message : String(error)
      }`
    );
  }
}

/**
 * Validates a plugin definition as the module loads it.
 *
 * Throws rather than returning an invalid object: a plugin that cannot be
 * described is not a weaker plugin, it is a broken one.
 */
export function defineCheck(definition: PluginDefinition): PluginDefinition {
  const source = definition.id ? `plugin '${definition.id}'` : 'plugin';
  const { plugin, issues } = validatePlugin(definition, source);
  if (!plugin) {
    throw new PluginLoadError(issues.map((issue) => `${issue.path}: ${issue.message}`).join('; '));
  }
  compatibility(plugin, source);
  return plugin;
}

/** Imports a plugin file and returns its validated definition. */
export async function loadPlugin(file: string): Promise<PluginDefinition> {
  let imported: { default?: unknown };
  try {
    imported = (await import(pathToFileURL(path.resolve(file)).href)) as { default?: unknown };
  } catch (error) {
    throw new PluginLoadError(
      `${file} could not be imported: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  const { plugin, issues } = validatePlugin(imported.default, file);
  if (!plugin) {
    throw new PluginLoadError(
      `${file} does not export a valid check: ${issues.map((issue) => `${issue.path}: ${issue.message}`).join('; ')}`
    );
  }
  compatibility(plugin, file);
  return plugin;
}

function isFinding(value: unknown): value is PluginFinding {
  if (value === null || typeof value !== 'object') return false;
  const finding = value as Partial<PluginFinding>;
  return (
    typeof finding.file === 'string' &&
    finding.file.length > 0 &&
    typeof finding.line === 'number' &&
    Number.isInteger(finding.line) &&
    finding.line > 0
  );
}

/**
 * Runs one plugin, holding it to the outcome contract.
 *
 * A finding must point at a file the plugin actually read. The engine checks that
 * against the file set's own record rather than trusting the number the plugin
 * wrote, which is what stops a check from reporting a line it never opened.
 */
export async function evaluatePlugin(
  plugin: PluginDefinition,
  files: FileSet,
  timeoutMs: number = DEFAULT_TIMEOUT_MS
): Promise<CheckOutcome> {
  const startedAt = Date.now();
  const reported: PluginFinding[] = [];
  const globs: Array<{ pattern: string; matched: number }> = [];

  const context: CheckContext = {
    checkId: plugin.id,
    target: files.target,
    files: {
      read: (relativePath) => files.read(relativePath),
      exists: (relativePath) => files.exists(relativePath),
      glob: async (pattern) => {
        const matched = await files.glob(pattern);
        globs.push({ pattern, matched: matched.length });
        return matched;
      },
    },
    report: (finding) => reported.push(finding),
    // Debug output only: a scan that printed every check's notes would bury the
    // findings. A no-op that pretends to log is worse than no method at all.
    log: (message) => {
      if (process.env['ARNIKO_LOG_LEVEL'] === 'debug') process.stderr.write(`[${plugin.id}] ${message}\n`);
    },
  };

  let returned: void | { findings: readonly PluginFinding[] } = undefined;
  let failure: { reason: string; kind: 'timeout' | 'internal' | 'crash' } | null = null;
  let timer: NodeJS.Timeout | null = null;

  try {
    returned = await Promise.race([
      Promise.resolve(plugin.run(context)),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`the check did not finish within ${timeoutMs} ms`)), timeoutMs);
      }),
    ]);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    failure = { reason: message, kind: message.includes('did not finish within') ? 'timeout' : 'crash' };
  } finally {
    if (timer) clearTimeout(timer);
  }

  const base = {
    id: plugin.id,
    name: plugin.name,
    severity: plugin.severity,
    examined: { files: files.reads, documents: 0 },
    skipped: [],
    undecided: 0,
    durationMs: Date.now() - startedAt,
  };

  if (failure) {
    return {
      ...base,
      status: 'failed',
      reason: `${plugin.id}: ${failure.reason}`,
      failureKind: failure.kind,
      findings: [],
    };
  }

  const collected = [...reported, ...(returned?.findings ?? [])];
  const examined = new Set(files.examined);
  const findings: ScanFinding[] = [];

  for (const [index, finding] of collected.entries()) {
    if (!isFinding(finding)) {
      return {
        ...base,
        status: 'failed',
        reason: `${plugin.id}: finding ${index} needs a file path and a positive line number`,
        failureKind: 'internal',
        findings,
      };
    }
    const file = finding.file.split(path.sep).join('/');
    if (!examined.has(file)) {
      return {
        ...base,
        status: 'failed',
        reason: `${plugin.id}: finding ${index} points at ${file}, which the check never read`,
        failureKind: 'internal',
        findings,
      };
    }
    const lines = files.lineCount(file);
    if (finding.line > lines) {
      return {
        ...base,
        status: 'failed',
        reason: `${plugin.id}: finding ${index} names ${file}:${finding.line}, and that file has ${lines} line(s)`,
        failureKind: 'internal',
        findings,
      };
    }
    const severity: Severity = finding.severity ?? plugin.severity;
    const built = buildFinding({ ...plugin, severity }, file, {
      line: finding.line,
      evidence: redactExcerpt(finding.evidence ?? finding.message ?? plugin.name),
    });
    if (finding.message) built.title = finding.message;
    findings.push(built);
  }

  findings.sort(
    (a, b) =>
      (a.location?.file ?? '').localeCompare(b.location?.file ?? '') ||
      (a.location?.line ?? 0) - (b.location?.line ?? 0)
  );

  if (findings.length === 0 && files.reads === 0) {
    // Two different answers hide behind "no findings and no reads". A check whose
    // own globs matched nothing had nothing to look at, and that is a skip with
    // the patterns named. A check that walked away without asking is a failure.
    const searched = globs.length > 0 && globs.every((glob) => glob.matched === 0);
    if (searched) {
      return {
        ...base,
        status: 'skipped',
        reason: `${plugin.id}: no file matched ${globs.map((glob) => glob.pattern).join(', ')}`,
        findings: [],
      };
    }
    return {
      ...base,
      status: 'failed',
      reason: `${plugin.id}: the check reported nothing without reading a file, so it did not look`,
      failureKind: 'internal',
      findings: [],
    };
  }

  return { ...base, status: 'completed', findings };
}

