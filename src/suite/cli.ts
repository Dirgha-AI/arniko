/**
 * `arniko suite`, `arniko gate`, `arniko decide` - the umbrella's own commands.
 *
 * The suite command is read-only: it lists the module map or probes it. The
 * gate and decide commands start another product's process with the argv the
 * user gave, and refuse when it is absent. Neither ever runs the action
 * without its module.
 */

import { formatDoctor, runDoctor, doctorJson } from './doctor.js';
import { execNoShell, runDecide, runGate, type ExecFn } from './exec.js';
import { SUITE_MODULES } from './registry.js';

/** The slice of the CLI's parsed arguments this command reads. */
export interface SuiteArgs {
  readonly format: string;
  readonly help: boolean;
}

const USAGE =
  'Usage: arniko suite [doctor] [--format json]\n' +
  '  (no subcommand)  the module map: what the suite contains and how to install each part\n' +
  '  doctor           probe every module; exit 1 when a required one is missing\n' +
  '  --format json    the same answer as a document';

export interface SuiteDeps {
  readonly exec?: ExecFn;
  readonly platform?: NodeJS.Platform;
}

export async function handleSuite(args: SuiteArgs, argv: readonly string[] = [], deps: SuiteDeps = {}): Promise<number> {
  // The main parser has no subcommand field: a command with subcommands parses
  // its own tail, like deps and graph do.
  const subcommand = argv.find((a) => !a.startsWith('-')) ?? null;
  if (args.help) {
    console.log(USAGE);
    return 0;
  }

  if (subcommand === null) {
    if (args.format === 'json') {
      console.log(JSON.stringify({ modules: SUITE_MODULES.map((m) => ({
        id: m.id, command: m.command, package: m.packageName, kind: m.kind,
        required: m.required, install: m.install, ifMissing: m.ifMissing,
      })) }, null, 2));
    } else {
      for (const m of SUITE_MODULES) {
        console.log(`${m.command.padEnd(18)} ${m.packageName.padEnd(20)} ${m.kind.padEnd(15)} ${m.install}`);
        console.log(`${''.padEnd(18)} if missing: ${m.ifMissing}`);
      }
    }
    return 0;
  }

  if (subcommand === 'doctor') {
    const report = await runDoctor({ exec: deps.exec ?? execNoShell, platform: deps.platform ?? process.platform });
    if (args.format === 'json') console.log(JSON.stringify(doctorJson(report), null, 2));
    else for (const line of formatDoctor(report)) console.log(line);
    return report.ok ? 0 : 1;
  }

  console.error(`Unknown suite subcommand: ${subcommand}\n${USAGE}`);
  return 1;
}

/** Print the outcome of a passthrough and return its exit code. */
function finish(outcome: { code: number; message?: string }): number {
  if (outcome.message) console.error(outcome.message);
  return outcome.code;
}

export async function handleGate(argv: readonly string[], exec: ExecFn = execNoShell): Promise<number> {
  const args = argv[0] === '--' ? argv.slice(1) : argv;
  if (args.length === 0) {
    console.error('Usage: arniko gate -- <lokahi arguments>');
    return 1;
  }
  return finish(await runGate(args, exec));
}

export async function handleDecide(argv: readonly string[], exec: ExecFn = execNoShell): Promise<number> {
  const args = argv[0] === '--' ? argv.slice(1) : argv;
  if (args.length === 0) {
    console.error('Usage: arniko decide -- <arniko-ddm arguments>');
    return 1;
  }
  return finish(await runDecide(args, exec));
}
