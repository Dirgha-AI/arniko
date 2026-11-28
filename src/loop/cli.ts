/**
 * `arniko loop` — a durable objective measured from the documents scans produce.
 *
 * v0 is one command and one report: two contract documents in, the movement
 * between them and the KPI arithmetic over that movement out. There is no
 * workspace to configure, no database, no scheduler and no dashboard. A loop is a
 * sequence of documents plus the arithmetic on it, and everything else is a
 * question about where those documents come from.
 *
 * Nothing here writes to a repository. `report` prints, `journal` appends one
 * chained line so the sequence survives, and `verify` re-walks the chain.
 */

import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { canonicalJsonPretty } from '../contract/canonical.js';
import { contractIssues } from '../contract/validate.js';
import type { ContractDocument } from '../contract/types.js';
import { censusOf } from './census.js';
import { appendJournal, journalPath, readJournal, verifyJournal } from './journal.js';
import { buildLoopReport, renderLoopReport, type LoopReport } from './report.js';

interface Flags {
  [key: string]: string | boolean | string[];
}

/** Every flag `arniko loop` accepts; anything else is refused before a report. */
const LOOP_FLAGS = new Set([
  'base',
  'base-commit',
  'format',
  'head',
  'head-commit',
  'help',
  'journal',
  'json',
  'out',
  'prefix',
  'repo',
]);

function unknown(flags: Flags): string[] {
  return Object.keys(flags)
    .filter((key) => !LOOP_FLAGS.has(key))
    .map((key) => `--${key}`);
}

function parseFlags(argv: string[]): { positional: string[]; flags: Flags } {
  const flags: Flags = {};
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq > 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
        continue;
      }
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

function str(value: string | boolean | string[] | undefined): string | undefined {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value[value.length - 1];
  return undefined;
}

function bool(value: string | boolean | string[] | undefined): boolean {
  return value === true || value === 'true' || value === '1';
}

/**
 * Reads a contract document and refuses one that does not validate.
 *
 * A loop over an invalid document would be arithmetic on a shape nobody agreed
 * to, so it stops here with the issues rather than reporting a number. This is
 * the same rule the CLI applies to a scan's own output.
 */
function readDocument(file: string): ContractDocument {
  let text: string;
  try {
    text = readFileSync(path.resolve(file), 'utf8');
  } catch {
    throw new Error(`cannot read ${file}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(`${file} is not JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  const issues = contractIssues(parsed);
  if (issues.length > 0) {
    throw new Error(`${file} is not a valid ${'arniko.findings/2'} document:\n- ${issues.join('\n- ')}`);
  }
  return parsed as ContractDocument;
}

/** The commit a name resolves to in a repository, or null. */
function resolveCommit(repository: string, name: string): string | null {
  const result = spawnSync('git', ['-C', repository, 'rev-parse', '--verify', '--quiet', `${name}^{commit}`], {
    encoding: 'utf8',
  });
  if (result.status !== 0) return null;
  return result.stdout.trim() || null;
}

/** Whether `file` exists at `commit`. A repository Arniko cannot read is not an answer. */
function fileExistsAt(repository: string, commit: string, file: string): boolean {
  const result = spawnSync('git', ['-C', repository, 'cat-file', '-e', `${commit}:${file}`], { encoding: 'utf8' });
  return result.status === 0;
}

function help(): string {
  return `arniko loop — a security objective measured from finding state transitions

USAGE
  arniko loop report --base <scan.json> --head <scan.json> [--repo <dir>]
                     [--base-commit <rev>] [--head-commit <rev>] [--prefix <dir>]
                     [--journal <file>] [--format json|table] [--out <file>]
  arniko loop verify --journal <file>

REPORT PIPES
  --base, --head       the two contract documents to compare, base first
  --format             table (default) or json, which carries every transition, KPI and task
  --out                write the report to a file instead of stdout

COMMIT LINKS
  --repo               repository to ask whether a retired finding's file still exists
  --base-commit,       commits the two documents describe; required for a retirement to be
  --head-commit        classified as an observed fix or a deleted file
  --prefix             path from the repository root to the scan target, when they differ

JOURNAL
  --journal            append this report to a hash chain, so the sequence is auditable
  arniko loop verify   re-walks the chain and re-digests every document still on disk

A report proposes; it never edits. Tasks carry a target state and the evidence that
state needs, and nothing here applies one.`;
}

export async function handleLoopCommand(argv: string[]): Promise<number> {
  const { positional, flags } = parseFlags(argv);
  const rejected = unknown(flags);
  if (rejected.length > 0) {
    for (const flag of rejected) console.error(`arniko loop: unknown option '${flag}'`);
    console.error(`Known options: ${[...LOOP_FLAGS].map((key) => `--${key}`).join(', ')}`);
    return 2;
  }
  const sub = positional[0];

  if (!sub || sub === 'help' || sub === '--help' || bool(flags['help'])) {
    console.log(help());
    return sub ? 0 : 1;
  }

  if (sub === 'verify') {
    const journal = str(flags['journal']);
    if (!journal) {
      console.error('loop verify needs --journal <file>');
      return 1;
    }
    const verification = verifyJournal(path.resolve(journal));
    const entries = readJournal(path.resolve(journal));
    if (bool(flags['json'])) {
      writeFileSync(1, canonicalJsonPretty({ ...verification, entries }));
    } else {
      // An empty answer and a missing file are different answers, and an entry
      // whose document is gone was not re-digested at all, so both are said out
      // loud rather than left for a reader to infer from a count.
      console.log(
        `journal ${journal}: ${verification.ok ? 'intact' : 'broken'}, ${verification.entries} entries, ` +
          `${verification.checked.length} document(s) re-digested` +
          (verification.exists ? '' : ' — the file does not exist'),
      );
      for (const gone of verification.missing) console.log(`  not on disk, so not re-digested: ${gone}`);
      for (const entry of entries) {
        console.log(
          `  ${String(entry.seq).padStart(3)}  ${entry.at}  commit ${entry.commit ?? 'none'}  scan ${entry.document.scanId}  ${entry.document.path}`,
        );
      }
      for (const problem of verification.problems) console.log(`  ${problem}`);
    }
    return verification.ok ? 0 : 1;
  }

  if (sub !== 'report') {
    console.error(`unknown loop subcommand: ${sub}`);
    console.log(help());
    return 1;
  }

  const basePath = str(flags['base']);
  const headPath = str(flags['head']);
  if (!basePath || !headPath) {
    console.error('loop report needs --base <scan.json> and --head <scan.json>');
    return 1;
  }

  let report: LoopReport;
  try {
    const base = readDocument(basePath);
    const head = readDocument(headPath);

    const repository = str(flags['repo']) ? path.resolve(str(flags['repo']) as string) : null;
    const prefix = str(flags['prefix']) ?? '';
    const baseName = str(flags['base-commit']) ?? null;
    const headName = str(flags['head-commit']) ?? null;
    const baseCommit = repository && baseName ? resolveCommit(repository, baseName) : null;
    const headCommit = repository && headName ? resolveCommit(repository, headName) : null;

    if (repository && baseName && !baseCommit) throw new Error(`${baseName} is not a commit in ${repository}`);
    if (repository && headName && !headCommit) throw new Error(`${headName} is not a commit in ${repository}`);

    const atHead = repository && headCommit
      ? (file: string) => fileExistsAt(repository, headCommit, prefix ? path.posix.join(prefix, file) : file)
      : undefined;

    report = buildLoopReport({
      base,
      head,
      basePath,
      headPath,
      repository,
      baseCommit: baseCommit ?? baseName,
      headCommit: headCommit ?? headName,
      commitsVerified: { base: baseCommit !== null, head: headCommit !== null },
      ...(atHead ? { fileAtHead: atHead } : {}),
    });
  } catch (error) {
    console.error(`loop report failed: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }

  const journal = str(flags['journal']);
  if (journal) {
    try {
      // The head document is the one the loop advances to, so it is the entry.
      const appended = appendJournal(path.resolve(journal), {
        repository: str(flags['repo']) ? path.resolve(str(flags['repo']) as string) : null,
        commit: report.head.commit.id,
        document: {
          path: journalPath(path.resolve(journal), headPath),
          digest: report.head.digest,
          scanId: report.head.scanId,
          completedAt: report.head.completedAt,
        },
      });
      if (!appended.verification.ok) {
        // Reaching here means a fresh entry failed its own check, which is a bug
        // in this module rather than a broken journal; say so instead of hiding it.
        console.error(`the journal did not verify after appending entry ${appended.entry.seq}`);
        return 1;
      }
    } catch (error) {
      console.error(error instanceof Error ? error.message : String(error));
      return 1;
    }
  }

  const format = str(flags['format']) ?? 'table';
  const output = format === 'json' ? canonicalJsonPretty(report) : renderLoopReport(report);
  const out = str(flags['out']);
  if (out) {
    writeFileSync(path.resolve(out), `${output}\n`);
    // The console line is for a person watching a CI log; the file is the artefact.
    const { head, base } = report.census;
    console.error(`${report.transitions.length} transitions, ${report.tasks.length} tasks; head ${head.findings} findings, base ${base.findings}; written to ${out}`);
  } else {
    writeFileSync(1, `${output}\n`);
  }
  return 0;
}

/** The report's own digest fields, for a caller that wants to compare two reports. */
export function reportDigests(report: LoopReport): { base: string; head: string } {
  return { base: report.base.digest, head: report.head.digest };
}

/** The census of a document on its own, for `arniko loop` callers that only have one. */
export function documentCensus(document: ContractDocument) {
  return censusOf(document);
}
