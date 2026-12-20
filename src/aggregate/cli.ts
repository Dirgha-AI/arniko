/**
 * `arniko aggregate` — the history of imported runs, and the faces over it.
 *
 * The subcommands are deliberately few: import a SARIF document (optionally
 * refuted by VEX documents), list what is stored, diff two runs, read a trend,
 * render the static dashboard, or serve the read-only JSON API. There is no
 * command that edits a stored run: the history is append-only, and a
 * correction is another import.
 *
 * Every command prints what it did not do as well as what it did. An import
 * with a SARIF issue prints the issue; a history with an unreadable line prints
 * the line; a diff whose runs are not comparable says so beside the counts.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { readVexDocument } from '../vex/consume.js';
import { startAggregateApi } from './api.js';
import { renderDashboard } from './dashboard.js';
import { RunStore } from './history.js';
import { importSarif } from './sarif.js';
import type { VexInput } from './vex.js';
import { applyVex } from './vex.js';
import { runRef, type AggregateRun, type TrendDimension } from './types.js';

/** Where output goes, so a test can read what a command said. */
export interface AggregateIo {
  out(text: string): void;
  err(text: string): void;
}

const consoleIo: AggregateIo = {
  out: (text) => process.stdout.write(text.endsWith('\n') ? text : `${text}\n`),
  err: (text) => process.stderr.write(text.endsWith('\n') ? text : `${text}\n`),
};

type FlagValue = string | boolean | string[];

interface Flags {
  [key: string]: FlagValue;
}

/** Every flag `arniko aggregate` accepts; anything else is refused before work. */
const AGGREGATE_FLAGS = new Set([
  'at',
  'by',
  'from',
  'help',
  'host',
  'json',
  'out',
  'port',
  'run-id',
  'store',
  'title',
  'to',
  'vex',
  'vex-product',
]);

function parseFlags(argv: string[]): { positional: string[]; flags: Flags } {
  const flags: Flags = {};
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;
    if (!arg.startsWith('--')) {
      positional.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    const key = eq > 0 ? arg.slice(2, eq) : arg.slice(2);
    const inline = eq > 0 ? arg.slice(eq + 1) : undefined;
    let value: FlagValue;
    if (inline !== undefined) {
      value = inline;
    } else {
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        value = next;
        i += 1;
      } else {
        value = true;
      }
    }
    // Repeated flags accumulate, so `--vex a.json --vex b.json` reads both.
    const existing = flags[key];
    if (existing === undefined) flags[key] = value;
    else if (Array.isArray(existing)) existing.push(String(value));
    else flags[key] = [String(existing), String(value)];
  }
  return { positional, flags };
}

function str(value: FlagValue | undefined): string | undefined {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value[value.length - 1];
  return undefined;
}

function many(value: FlagValue | undefined): string[] {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string') return [value];
  return [];
}

function bool(value: FlagValue | undefined): boolean {
  return value === true || value === 'true' || value === '1';
}

function jsonOutput(io: AggregateIo, value: unknown): void {
  io.out(JSON.stringify(value, null, 2));
}

function storeOf(flags: Flags, io: AggregateIo, command: string): RunStore | null {
  const directory = str(flags.store);
  if (!directory) {
    io.err(`${command} needs --store <directory>: the history lives somewhere`);
    return null;
  }
  return new RunStore(directory);
}

function vexInputs(flags: Flags): VexInput[] {
  const documents: VexInput[] = [];
  for (const path of many(flags.vex)) {
    if (path === 'true') throw new Error('--vex needs a file path');
    documents.push({ path, reading: readVexDocument(readFileSync(resolve(path), 'utf8'), path) });
  }
  return documents;
}

function printIssues(io: AggregateIo, issues: readonly string[]): void {
  for (const issue of issues) io.err(`  note: ${issue}`);
}

function runLine(run: AggregateRun): string {
  return `run ${run.id}: ${run.summary.total} finding(s), ${run.summary.suppressed} suppressed, ${run.summary.actionable} actionable`;
}

function help(): string {
  return `arniko aggregate — imported runs, their history and the faces over it

USAGE
  arniko aggregate import <sarif.json...> --store <dir> [--run-id <id>] [--at <iso>]
                            [--vex <file>]... [--vex-product <purl>] [--json]
  arniko aggregate list --store <dir> [--json]
  arniko aggregate diff --store <dir> --from <run> --to <run> [--json]
  arniko aggregate trend --store <dir> [--by rule|package] [--json]
  arniko aggregate dashboard --store <dir> --out <file> [--from <run>] [--to <run>]
                            [--title <text>]
  arniko aggregate serve --store <dir> [--port 8787] [--host 127.0.0.1]

WHAT EACH DOES
  import     Reads anyone's SARIF 2.1.0 into the one finding shape and appends
             the run. --vex refutes findings first; they stay, marked and
             counted as suppressed. --run-id only names a single imported file.
  list       Every stored run, oldest first, with the lines that were unreadable.
  diff       Two runs by finding identity: added, removed, unchanged, and the
             suppression changes. A removal is not called a fix when the newer
             run ran fewer producers or did not complete.
  trend      Per rule (or package), the total and suppressed count at every run.
  dashboard  One static HTML file: summary, diff, VEX-suppressed section, runs.
  serve      The read-only JSON API over the same store. Binds 127.0.0.1 by
             default; the port is the only thing that makes it reachable.

The store is append-only: runs.jsonl, one run per line. Nothing here rewrites it.`;
}

export async function handleAggregateCommand(argv: string[], io: AggregateIo = consoleIo): Promise<number> {
  const { positional, flags } = parseFlags(argv);
  const rejected = Object.keys(flags).filter((key) => !AGGREGATE_FLAGS.has(key));
  if (rejected.length > 0) {
    for (const key of rejected) io.err(`arniko aggregate: unknown option '--${key}'`);
    io.err(`Known options: ${[...AGGREGATE_FLAGS].map((key) => `--${key}`).join(', ')}`);
    return 2;
  }

  const sub = positional[0];
  if (!sub || sub === 'help' || bool(flags.help)) {
    io.out(help());
    return sub ? 0 : 1;
  }

  if (sub === 'import') {
    const files = positional.slice(1);
    if (files.length === 0) {
      io.err('aggregate import needs at least one SARIF file');
      return 1;
    }
    if (files.length > 1 && str(flags['run-id'])) {
      io.err('--run-id names one run, and more than one file was given; import them separately');
      return 1;
    }
    const store = storeOf(flags, io, 'aggregate import');
    if (!store) return 1;
    let vex: VexInput[];
    try {
      vex = vexInputs(flags);
    } catch (error) {
      io.err(`aggregate import failed: ${error instanceof Error ? error.message : String(error)}`);
      return 1;
    }
    const product = str(flags['vex-product']) ?? null;
    const createdAt = str(flags.at);
    const json = bool(flags.json);

    for (const file of files) {
      let text: string;
      try {
        text = readFileSync(resolve(file), 'utf8');
      } catch {
        io.err(`aggregate import failed: cannot read ${file}`);
        return 1;
      }
      let run: AggregateRun;
      let issues: string[];
      let accounting: ReturnType<typeof applyVex>['accounting'] | null = null;
      try {
        const imported = importSarif(text, {
          source: file,
          ...(createdAt ? { createdAt } : {}),
          ...(str(flags['run-id']) ? { runId: str(flags['run-id']) as string } : {}),
        });
        run = imported.run;
        issues = imported.issues;
        if (vex.length > 0) {
          const applied = applyVex(run, vex, { product });
          run = applied.run;
          accounting = applied.accounting;
        }
        store.append(run);
      } catch (error) {
        io.err(`aggregate import failed for ${file}: ${error instanceof Error ? error.message : String(error)}`);
        return 1;
      }

      if (json) {
        jsonOutput(io, { run: runRef(run), issues, vex: accounting });
      } else {
        io.out(runLine(run));
        printIssues(io, issues);
        for (const document of accounting?.documents ?? []) {
          io.out(
            `  vex ${document.path} (${document.format}): ${document.statements} statement(s), ${document.suppressed} suppressed, ${document.ignored} ignored`,
          );
        }
        if (accounting && accounting.withoutJustification > 0) {
          io.err(
            `  note: ${accounting.withoutJustification} suppressed finding(s) have no justification in the VEX document`,
          );
        }
        for (const ignored of accounting?.ignored ?? []) {
          io.err(`  vex: ${ignored.source}: ${ignored.reason}`);
        }
      }
    }
    return 0;
  }

  if (sub === 'list') {
    const store = storeOf(flags, io, 'aggregate list');
    if (!store) return 1;
    const { runs, issues } = store.read();
    if (bool(flags.json)) {
      jsonOutput(io, { store: store.file, runs: runs.map(runRef), issues });
    } else {
      io.out(`history ${store.file}: ${runs.length} run(s)`);
      for (const run of runs) {
        io.out(
          `${run.id}  ${run.createdAt}  findings ${run.summary.total}  suppressed ${run.summary.suppressed}  actionable ${run.summary.actionable}  [${run.producers.map((producer) => producer.name).join(', ') || 'unknown'}]`,
        );
      }
      printIssues(io, issues);
    }
    return 0;
  }

  if (sub === 'diff') {
    const store = storeOf(flags, io, 'aggregate diff');
    if (!store) return 1;
    const from = str(flags.from);
    const to = str(flags.to);
    if (!from || !to) {
      io.err('aggregate diff needs --from <run> and --to <run>');
      return 1;
    }
    try {
      const diff = store.diff(from, to);
      if (bool(flags.json)) {
        jsonOutput(io, diff);
      } else {
        io.out(
          `${diff.from.id} -> ${diff.to.id}: ${diff.counts.added} added, ${diff.counts.removed} removed, ${diff.counts.unchanged} unchanged, ${diff.counts.newlySuppressed} newly suppressed, ${diff.counts.noLongerSuppressed} no longer suppressed`,
        );
        if (!diff.comparable) io.err(`  NOT COMPARABLE: ${diff.reason}`);
        for (const finding of diff.added) {
          io.out(`  + ${finding.severity}  ${finding.ruleId}  ${finding.location ? `${finding.location.file}:${finding.location.line ?? ''}` : 'no location'}  ${finding.message}`);
        }
        for (const finding of diff.removed) {
          io.out(`  - ${finding.severity}  ${finding.ruleId}  ${finding.location ? `${finding.location.file}:${finding.location.line ?? ''}` : 'no location'}  ${finding.message}`);
        }
      }
      return 0;
    } catch (error) {
      io.err(`aggregate diff failed: ${error instanceof Error ? error.message : String(error)}`);
      return 1;
    }
  }

  if (sub === 'trend') {
    const store = storeOf(flags, io, 'aggregate trend');
    if (!store) return 1;
    const by = str(flags.by) ?? 'rule';
    if (by !== 'rule' && by !== 'package') {
      io.err(`aggregate trend: --by must be rule or package, not ${by}`);
      return 1;
    }
    const series = store.trend(by as TrendDimension);
    if (bool(flags.json)) {
      jsonOutput(io, { by, series });
    } else {
      for (const entry of series) {
        io.out(`${entry.key}`);
        for (const point of entry.points) {
          io.out(`  ${point.runId}  ${point.createdAt}  total ${point.total}  suppressed ${point.suppressed}  actionable ${point.actionable}`);
        }
      }
    }
    return 0;
  }

  if (sub === 'dashboard') {
    const store = storeOf(flags, io, 'aggregate dashboard');
    if (!store) return 1;
    const out = str(flags.out);
    if (!out) {
      io.err('aggregate dashboard needs --out <file>');
      return 1;
    }
    const { runs, issues } = store.read();
    const html = renderDashboard(runs, issues, {
      from: str(flags.from) ?? null,
      to: str(flags.to) ?? null,
      ...(str(flags.title) ? { title: str(flags.title) as string } : {}),
    });
    writeFileSync(resolve(out), html, 'utf8');
    io.out(`dashboard written to ${out}: ${runs.length} run(s)${issues.length > 0 ? `, ${issues.length} unreadable history line(s) named in the page` : ''}`);
    return 0;
  }

  if (sub === 'serve') {
    const store = storeOf(flags, io, 'aggregate serve');
    if (!store) return 1;
    const port = Number(str(flags.port) ?? '8787');
    if (!Number.isInteger(port) || port < 0 || port > 65_535) {
      io.err(`aggregate serve: --port must be an integer from 0 to 65535, not ${str(flags.port)}`);
      return 1;
    }
    const host = str(flags.host) ?? '127.0.0.1';
    const api = await startAggregateApi({ store, host, port });
    io.out(`serving ${store.file} at ${api.url} (read-only; press Ctrl-C to stop)`);
    await new Promise<void>((resolveStop) => {
      process.once('SIGINT', resolveStop);
      process.once('SIGTERM', resolveStop);
    });
    await api.close();
    return 0;
  }

  io.err(`unknown aggregate subcommand: ${sub}`);
  io.out(help());
  return 1;
}
