/**
 * `arniko version-doctor` — report the version claims and their drift.
 *
 * It reads and prints. There is no flag that writes a version, moves a tag or
 * edits a doc, because a release number is a decision and this command is a
 * diagnosis.
 *
 *   arniko version-doctor [--root <dir>] [--json] [--check]
 *
 * Exit: 0 report printed, 1 with --check when a claim is missing or disagrees,
 * 2 a flag this command does not know.
 */

import { canonicalJsonPretty } from '../contract/canonical.js';
import { inspectVersions, renderVersionDoctor, VERSION_DOCTOR_SCHEMA } from './doctor.js';

interface Flags {
  [key: string]: string | boolean;
}

const FLAGS = new Set(['check', 'help', 'json', 'root']);

function parse(argv: string[]): Flags {
  const flags: Flags = {};
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    if (!arg || !arg.startsWith('--')) continue;
    const eq = arg.indexOf('=');
    if (eq > 0) {
      flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      continue;
    }
    const key = arg.slice(2);
    const next = argv[index + 1];
    if (next && !next.startsWith('--')) {
      flags[key] = next;
      index += 1;
    } else {
      flags[key] = true;
    }
  }
  return flags;
}

function str(value: string | boolean | undefined): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

function usage(): string {
  return `arniko version-doctor — report package, git, docs and artifact version drift

USAGE:
  arniko version-doctor [--root <dir>] [--json] [--check]

OPTIONS:
  --root <dir>   The checkout to inspect (default: the working directory)
  --json         Print the report as ${VERSION_DOCTOR_SCHEMA} JSON
  --check        Exit 1 when a claim is missing or disagrees; print nothing extra
  --help         Print this text

The command reads only. It never edits package.json, a doc, a tag or a build.
`;
}

export async function handleVersionDoctorCommand(argv: string[]): Promise<number> {
  const flags = parse(argv);
  const rejected = Object.keys(flags).filter((key) => !FLAGS.has(key));
  if (rejected.length > 0) {
    for (const flag of rejected) process.stderr.write(`arniko version-doctor: unknown option '--${flag}'\n`);
    process.stderr.write(`Known options: ${[...FLAGS].map((key) => `--${key}`).join(', ')}\n`);
    return 2;
  }
  if (flags['help']) {
    process.stdout.write(usage());
    return 0;
  }

  const root = str(flags['root']) ?? process.cwd();
  const report = inspectVersions(root);
  if (flags['json']) {
    process.stdout.write(`${canonicalJsonPretty(report)}\n`);
  } else {
    process.stdout.write(renderVersionDoctor(report));
  }
  if (flags['check'] && !report.consistent) return 1;
  return 0;
}
