/**
 * `arniko robotics` — the CLI around the robotics supply-chain gate.
 *
 *     arniko robotics gate <dir> [--out <dir>] [--json] [--signing-key <pem>] [--now <iso>]
 *
 * Exit codes: 0 pass, 1 fail (error findings, no artifacts, or a silent pass),
 * 2 usage or input error.
 */
import { readFileSync } from 'node:fs';
import { RoboticsGateError, runRoboticsGate, type RoboticsGateResult } from './gate.js';
export interface RoboticsCliIo { out: (line: string) => void; err: (line: string) => void }
const DEFAULT_IO: RoboticsCliIo = { out: (line) => console.log(line), err: (line) => console.error(line) };
const HELP = `arniko robotics — supply-chain gate for robotics packages

USAGE:
  arniko robotics gate <dir> [--out <dir>] [--json] [--signing-key <pem>] [--now <iso>]

Each family runs only when its artifact exists: js_deps, wasm, python_deps,
urdf, srdf, ros2_package, controllers. A family with no artifact is not_run
with a reason; a family that claims a pass without an artifact is a silent
pass and fails the gate.

With --out <dir> the gate writes a validated CycloneDX 1.6 SBOM, an OpenVEX
0.2.0 document, its detached Ed25519 signature when --signing-key is given, a
CSAF attestation when the native VEX engine is built, and robotics-gate.json.

EXIT CODES: 0 pass, 1 fail (error findings, no artifacts, or a silent pass), 2 usage or input error.
`;
interface GateFlags { target: string | null; out: string | null; signingKey: string | null; now: string | null; json: boolean; help: boolean }
function parseGateFlags(argv: readonly string[]): GateFlags | string {
  const flags: GateFlags = { target: null, out: null, signingKey: null, now: null, json: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--help' || arg === '-h') flags.help = true;
    else if (arg === '--json') flags.json = true;
    else if (arg === '--now' || arg === '--out' || arg === '--signing-key') {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('--')) return `${arg} needs a value`;
      i += 1;
      if (arg === '--now') flags.now = value; else if (arg === '--out') flags.out = value; else flags.signingKey = value;
    } else if (arg.startsWith('-')) return `unknown option: ${arg}`;
    else if (flags.target !== null) return `unexpected argument: ${arg}`;
    else flags.target = arg;
  }
  return flags;
}
function formatSummary(result: RoboticsGateResult): string {
  const errors = result.findings.filter((item) => item.severity === 'error').length;
  const lines = [
    `robotics gate: ${result.verdict.toUpperCase()}`,
    `target: ${result.target}`,
    `findings: ${result.findings.length} (${errors} errors)`,
    `silent passes: ${result.silent_passes} (${result.silent_pass_percent.toFixed(1)}%)`,
    'coverage:',
  ];
  for (const record of result.coverage) {
    const detail = record.status === 'checked' ? `${record.artifacts.length} artifact(s), ${record.findings} finding(s)` : record.reason ?? 'not run';
    lines.push(`  ${record.family.padEnd(13)} ${record.status.padEnd(8)} ${detail}`);
  }
  for (const item of result.findings) lines.push(`  ERROR ${item.code} ${item.file}${item.detail ? ` [${item.detail}]` : ''}: ${item.message}`);
  if (result.emissions.out_dir) {
    const emitted = [result.emissions.sbom, result.emissions.openvex, result.emissions.openvex_signature].filter(Boolean);
    const csaf = result.emissions.csaf.status === 'written' ? ', robotics-vex.csaf.json' : '';
    lines.push(`emitted in ${result.emissions.out_dir}: ${emitted.join(', ')}${csaf}, robotics-gate.json`);
  }
  return lines.join('\n');
}
export async function handleRoboticsCommand(argv: string[], io: RoboticsCliIo = DEFAULT_IO): Promise<number> {
  const [subcommand, ...rest] = argv;
  if (!subcommand || subcommand === '--help' || subcommand === '-h' || subcommand === 'help') {
    io.out(HELP);
    return subcommand ? 0 : 2;
  }
  if (subcommand !== 'gate') {
    io.err(`robotics: unknown subcommand: ${subcommand}`);
    io.out(HELP);
    return 2;
  }
  const parsed = parseGateFlags(rest);
  if (typeof parsed === 'string') {
    io.err(`robotics gate: ${parsed}`);
    return 2;
  }
  if (parsed.help) {
    io.out(HELP);
    return 0;
  }
  if (!parsed.target) {
    io.err('robotics gate: a target directory is required');
    return 2;
  }
  let signingKeyPem: string | undefined;
  if (parsed.signingKey) {
    try {
      signingKeyPem = readFileSync(parsed.signingKey, 'utf8');
    } catch (error) {
      io.err(`robotics gate: signing key could not be read: ${error instanceof Error ? error.message : String(error)}`);
      return 2;
    }
  }
  try {
    const result = await runRoboticsGate({
      root: parsed.target,
      outDir: parsed.out ?? undefined,
      signingKeyPem,
      now: parsed.now ? new Date(parsed.now) : undefined,
    });
    io.out(parsed.json ? JSON.stringify(result, null, 2) : formatSummary(result));
    return result.verdict === 'pass' ? 0 : 1;
  } catch (error) {
    if (error instanceof RoboticsGateError) {
      io.err(`robotics gate: ${error.message}`);
      return 2;
    }
    throw error;
  }
}
