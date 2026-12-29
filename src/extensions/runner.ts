/**
 * Loading and running a bundle of checks.
 *
 * A bundle is a directory of documents and plugin modules. It is loaded whole and
 * run whole: one document that does not validate fails the run, because a bundle
 * that quietly skipped a check would report a tree as clean against a policy it
 * never applied.
 */

import { promises as fs } from 'node:fs';
import path from 'node:path';
import { evaluateDeclarative } from './engine.js';
import { evaluatePlugin, loadPlugin, PluginLoadError, IncompatibleSdkError } from './plugin.js';
import { FileSet, type FileSetOptions } from './files.js';
import { loadIacFile, runIacPack, type IacPackFile } from './iac.js';
import type { TsParser } from '../graph/languages.js';
import type { Lang } from '../graph/types.js';
import { parseRuleCollection } from './rules.js';
import { collectionVersionIssue } from './version.js';
import { parseCheckDocument } from './spec.js';
import type { CheckIssue, CheckOutcome, CheckRun, DeclarativeCheck, PluginDefinition } from './types.js';

const CHECK_FILE = /\.check\.(ya?ml|json|m?js)$/i;
const IAC_FILE = /\.iac\.ya?ml$/i;
const RULES_FILE = /\.rules\.(ya?ml|json)$/i;

export interface CheckSet {
  directory: string;
  declarative: DeclarativeCheck[];
  plugins: PluginDefinition[];
  /** Infrastructure packs, in the shipped format, run by `src/iac`. */
  iac: IacPackFile[];
  issues: CheckIssue[];
  /** Files that were read, in load order, for reporting. */
  sources: string[];
}

export class CheckSetError extends Error {}

/** Whether a path names a check the loader would read. */
export function isCheckFile(file: string): boolean {
  const base = path.basename(file);
  return CHECK_FILE.test(base) || IAC_FILE.test(base) || RULES_FILE.test(base);
}

/**
 * Loads every check in a directory, or the single check a path names.
 *
 * Problems are collected rather than thrown, so `arniko check lint` can report
 * all of them at once. `runCheckSet` still refuses to run a set with any issue.
 */
export interface LoadCheckSetOptions {
  /** Injects the running version in tests; an explicit null or empty value is unknown. */
  arnikoVersion?: string | null;
}

export async function loadCheckSet(target: string, options: LoadCheckSetOptions = {}): Promise<CheckSet> {
  const resolved = path.resolve(target);
  const set: CheckSet = { directory: resolved, declarative: [], plugins: [], iac: [], issues: [], sources: [] };

  let files: string[];
  let stat: Awaited<ReturnType<typeof fs.stat>>;
  try {
    stat = await fs.stat(resolved);
  } catch (error) {
    throw new CheckSetError(
      `${target} could not be read: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (stat.isDirectory()) {
    let entries: string[];
    try {
      entries = await fs.readdir(resolved);
    } catch (error) {
      throw new CheckSetError(
        `${target} could not be listed: ${error instanceof Error ? error.message : String(error)}`
      );
    }
    files = entries
      .filter((entry) => isCheckFile(entry))
      .map((entry) => path.join(resolved, entry))
      .sort();
  } else if (stat.isFile()) {
    files = [resolved];
  } else {
    throw new CheckSetError(`${target} is neither a file nor a directory`);
  }

  const seen = new Map<string, string>();

  for (const file of files) {
    const source = path.relative(resolved, file) || path.basename(file);
    set.sources.push(source);
    let text: string;
    try {
      text = await fs.readFile(file, 'utf8');
    } catch (error) {
      set.issues.push({
        source,
        path: '(file)',
        message: `could not be read: ${error instanceof Error ? error.message : String(error)}`,
        severity: 'error',
      });
      continue;
    }

    if (IAC_FILE.test(file)) {
      const loaded = loadIacFile(text, source);
      if (!loaded.file) {
        set.issues.push(...loaded.issues);
        continue;
      }
      const clash = loaded.file.checks.find((check) => seen.has(check.id));
      if (clash) {
        set.issues.push({
          source,
          path: 'checks',
          message: `'${clash.id}' is already declared in ${seen.get(clash.id)}`,
          severity: 'error',
        });
        continue;
      }
      for (const check of loaded.file.checks) seen.set(check.id, source);
      set.iac.push(loaded.file);
      continue;
    }

    if (RULES_FILE.test(file)) {
      const parsed = parseRuleCollection(text, source);
      set.issues.push(...parsed.issues);
      if (parsed.collection === null || parsed.issues.length > 0) continue;
      const versionIssue = collectionVersionIssue(parsed.collection, source, options.arnikoVersion);
      if (versionIssue !== undefined) {
        set.issues.push(versionIssue);
        continue;
      }
      const clash = parsed.collection.rules.find((rule) => seen.has(rule.id));
      if (clash) {
        set.issues.push({
          source,
          path: 'rules',
          message: `'${clash.id}' is already declared in ${seen.get(clash.id)}`,
          severity: 'error',
        });
        continue;
      }
      for (const rule of parsed.collection.rules) {
        seen.set(rule.id, source);
        set.declarative.push(rule);
      }
      continue;
    }

    if (/\.m?js$/i.test(file)) {
      try {
        const plugin = await loadPlugin(file);
        const previous = seen.get(plugin.id);
        if (previous) {
          set.issues.push({
            source,
            path: 'id',
            message: `'${plugin.id}' is already declared in ${previous}`,
            severity: 'error',
          });
          continue;
        }
        seen.set(plugin.id, source);
        set.plugins.push(plugin);
      } catch (error) {
        if (error instanceof PluginLoadError || error instanceof IncompatibleSdkError) {
          set.issues.push({ source, path: '(default export)', message: error.message, severity: 'error' });
          continue;
        }
        throw error;
      }
      continue;
    }

    const parsed = parseCheckDocument(text, source);
    if (!parsed.check) {
      set.issues.push(...parsed.issues);
      continue;
    }
    const previous = seen.get(parsed.check.id);
    if (previous) {
      set.issues.push({
        source,
        path: 'id',
        message: `'${parsed.check.id}' is already declared in ${previous}`,
        severity: 'error',
      });
      continue;
    }
    seen.set(parsed.check.id, source);
    set.declarative.push(parsed.check);
  }

  if (files.length === 0) {
    set.issues.push({
      source: path.basename(resolved),
      path: '(directory)',
      message: `no check files found; a check is named *.check.yaml, *.check.json, *.check.mjs, *.iac.yaml or *.rules.yaml`,
      severity: 'error',
    });
  }

  return set;
}

export function aggregate(checks: CheckOutcome[]): CheckRun {
  const findings = checks.flatMap((check) => check.findings);
  const examined = checks.reduce(
    (total, check) => ({
      files: total.files + check.examined.files,
      documents: total.documents + check.examined.documents,
    }),
    { files: 0, documents: 0 }
  );
  const failed = checks.filter((check) => check.status === 'failed');
  const completed = checks.filter((check) => check.status === 'completed');
  const skipped = checks.filter((check) => check.status === 'skipped');

  if (failed.length > 0) {
    return {
      status: 'failed',
      failureKind: failed[0]?.failureKind ?? 'internal',
      reason: failed.map((check) => `${check.id}: ${check.reason ?? 'failed without a reason'}`).join('; '),
      findings,
      checks,
      examined,
    };
  }
  if (completed.length === 0) {
    return {
      status: 'skipped',
      reason:
        skipped.length > 0
          ? skipped.map((check) => `${check.id}: ${check.reason ?? 'skipped'}`).join('; ')
          : 'no check ran',
      findings: [],
      checks,
      examined,
    };
  }
  // Two gaps that must not read as a clean sweep: a check that had nothing to
  // read, and a check that could not decide some of its resources.
  const gaps = skipped.map((check) => `${check.id} had nothing to read`);
  const undecided = completed.filter((check) => (check.undecided ?? 0) > 0);
  for (const check of undecided) gaps.push(`${check.id} left ${check.undecided} decision(s) unresolved`);
  return {
    status: 'completed',
    reason: gaps.length > 0 ? gaps.join('; ') : undefined,
    findings,
    checks,
    examined,
  };
}

/** A check that throws is a failed check with its message, never a stopped run. */
async function evaluate(
  check: { id: string; name: string; severity: CheckOutcome['severity'] },
  run: () => Promise<CheckOutcome>
): Promise<CheckOutcome> {
  const startedAt = Date.now();
  try {
    return await run();
  } catch (error) {
    return {
      id: check.id,
      name: check.name,
      severity: check.severity,
      status: 'failed',
      reason: `${check.id}: ${error instanceof Error ? error.message : String(error)}`,
      failureKind: 'internal',
      findings: [],
      examined: { files: 0, documents: 0 },
      skipped: [],
      undecided: 0,
      durationMs: Date.now() - startedAt,
    };
  }
}

export interface RunOptions extends FileSetOptions {
  timeoutMs?: number;
  /** Loads the native parser for a rule collection rule's declared language. */
  parserFor?: (lang: Lang) => Promise<TsParser>;
}

/**
 * Runs every check in a set against a target.
 *
 * A set with validation issues does not run at all. The alternative — run the
 * checks that parsed and report the scan as completed — would apply half a policy
 * and present the result as the whole of it.
 */
export async function runCheckSet(set: CheckSet, target: string, options: RunOptions = {}): Promise<CheckRun> {
  if (set.issues.length > 0) {
    return {
      status: 'failed',
      failureKind: 'internal',
      reason: set.issues.map((issue) => `${issue.source} ${issue.path}: ${issue.message}`).join('; '),
      findings: [],
      checks: [],
      examined: { files: 0, documents: 0 },
    };
  }

  let listing: Promise<string[]>;
  try {
    listing = new FileSet(target, options).list();
    await listing;
  } catch (error) {
    return {
      status: 'failed',
      failureKind: 'internal',
      reason: error instanceof Error ? error.message : String(error),
      findings: [],
      checks: [],
      examined: { files: 0, documents: 0 },
    };
  }

  const checks: CheckOutcome[] = [];
  for (const check of set.declarative) {
    checks.push(
      await evaluate(check, () =>
        evaluateDeclarative(check, new FileSet(target, { ...options, listing }), { parserFor: options.parserFor })
      )
    );
  }
  for (const plugin of set.plugins) {
    checks.push(
      await evaluate(plugin, () =>
        evaluatePlugin(plugin, new FileSet(target, { ...options, listing }), options.timeoutMs)
      )
    );
  }
  for (const pack of set.iac) {
    checks.push(...runIacPack(pack, target));
  }

  return aggregate(checks);
}
