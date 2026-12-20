/**
 * `arniko licenses`: the licence report and the policy gate.
 *
 * Two sources, one analysis. `--target` builds the SBOM inventory from the tree,
 * the same walk `arniko sbom` does; `--sbom` reads a CycloneDX or SPDX document
 * a pipeline already wrote. The report is printed in the requested format and
 * the exit code is the policy's (0 pass, 1 violation, 2 error), so a pipeline
 * reads the gate rather than grepping the output.
 *
 * A malformed flag is exit 2 like every other unreadable input: this command
 * never answers "pass" because it could not understand what it was asked.
 */

import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { readLicensePolicy, evaluateLicenses } from '../../policy/licenses.js';
import { PolicyFileError, type PolicyLicenseDecision } from '../../policy/types.js';
import { buildInventory } from '../sbom/index.js';
import { analyzeLicenses } from './analyze.js';
import { LICENSE_EXIT, LicensePolicyError } from './policy.js';
import { renderLicenseJson, renderLicenseMarkdown, renderLicenseSummary, renderLicenseTable } from './report.js';
import { fromInventory, LicenseSourceError, readSbomFile, type LicenseInput } from './sbom-input.js';

const USAGE = `Usage: arniko licenses [options]

Read every component's declared licence, normalize it to SPDX, and judge it
against a licence policy.

  --target <dir>       Read the SBOM inventory from this tree (default: .)
  --sbom <file>        Read a CycloneDX or SPDX JSON document instead
  --policy <file>      The policy file: arniko.policy/1 (its licenses section) or
                       the standalone arniko.license-policy/1
  --format <type>      table (default), json or md
  --output, -o <file>  Write the report to a file instead of stdout
  --include-dev        Judge dev-only components too (the default unless --no-dev)
  --no-dev             Report dev-only components without judging them
  --fail-on-review     A review outcome fails the gate (exit 1)
  --all                List permissive components in the table as well
  --help, -h           Show this help

Exit codes: 0 pass, 1 policy violation, 2 error (unreadable input or policy).`;

interface LicensesArgs {
  target: string;
  targetGiven: boolean;
  sbom: string | null;
  policy: string | null;
  format: 'table' | 'json' | 'md';
  output: string | null;
  includeDev: boolean | null;
  failOnReview: boolean | null;
  all: boolean;
  help: boolean;
}

function parseArgs(argv: string[]): LicensesArgs {
  const args: LicensesArgs = {
    target: '.',
    targetGiven: false,
    sbom: null,
    policy: null,
    format: 'table',
    output: null,
    includeDev: null,
    failOnReview: null,
    all: false,
    help: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] ?? '';
    const next = (): string => {
      index += 1;
      const value = argv[index];
      if (value === undefined) throw new Error(`${arg} needs a value`);
      return value;
    };
    switch (arg) {
      case '--target':
        args.target = next();
        args.targetGiven = true;
        break;
      case '--sbom':
        args.sbom = next();
        break;
      case '--policy':
        args.policy = next();
        break;
      case '--format': {
        const value = next();
        if (value !== 'table' && value !== 'json' && value !== 'md') {
          throw new Error(`--format ${value}: use table, json or md`);
        }
        args.format = value;
        break;
      }
      case '--output':
      case '-o':
        args.output = next();
        break;
      case '--include-dev':
        args.includeDev = true;
        break;
      case '--no-dev':
        args.includeDev = false;
        break;
      case '--fail-on-review':
        args.failOnReview = true;
        break;
      case '--all':
        args.all = true;
        break;
      case '--help':
      case '-h':
        args.help = true;
        break;
      default:
        throw new Error(`Unknown option: ${arg}`);
    }
  }

  if (args.sbom !== null && args.targetGiven) {
    throw new Error('--sbom and --target name two different sources; give one');
  }
  return args;
}

async function inputFromTree(target: string): Promise<LicenseInput> {
  const inventory = await buildInventory({ root: resolve(target) });
  if (inventory.sources.length === 0) {
    throw new LicenseSourceError(
      `no manifest or lockfile in ${target}. An SBOM needs one: package.json with a lockfile, pyproject.toml or requirements.txt, go.mod, pom.xml, Cargo.lock, Gemfile.lock, composer.lock or packages.lock.json.`,
    );
  }
  return fromInventory(inventory);
}

async function readPolicyText(path: string): Promise<string> {
  try {
    return await readFile(path, 'utf8');
  } catch (error) {
    throw new LicensePolicyError(path, [
      `the file could not be read: ${error instanceof Error ? error.message : String(error)}`,
    ]);
  }
}

async function writeAll(stream: NodeJS.WriteStream, text: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    if (stream.write(text)) {
      resolve();
      return;
    }
    const done = (): void => {
      stream.off('drain', done);
      stream.off('error', failed);
      resolve();
    };
    const failed = (error: Error): void => {
      stream.off('drain', done);
      stream.off('error', failed);
      reject(error);
    };
    stream.once('drain', done);
    stream.once('error', failed);
  });
}

export async function handleLicensesCommand(argv: string[]): Promise<number> {
  let args: LicensesArgs;
  try {
    args = parseArgs(argv);
  } catch (error) {
    console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
    console.error(USAGE);
    return LICENSE_EXIT.error;
  }

  if (args.help) {
    console.log(USAGE);
    return 0;
  }

  try {
    const input = args.sbom !== null ? await readSbomFile(resolve(args.sbom)) : await inputFromTree(args.target);
    const report = analyzeLicenses(input);

    // One decision path. A policy file is read by the engine's licence section
    // (or its standalone predecessor); with no file the engine's built-in
    // policy is the same constant this command always used. The CLI never
    // re-derives an action, so it cannot disagree with the policy engine.
    let decision: PolicyLicenseDecision;
    if (args.policy !== null) {
      const policyPath = resolve(args.policy);
      const source = readLicensePolicy(await readPolicyText(policyPath), policyPath);
      decision = evaluateLicenses(report, {
        section: source.section,
        policyPath: source.policyPath,
        sectionPath: source.sectionPath,
        includeDev: args.includeDev,
        failOnReview: args.failOnReview,
      });
    } else {
      decision = evaluateLicenses(report, { includeDev: args.includeDev, failOnReview: args.failOnReview });
    }

    const rendered =
      args.format === 'json'
        ? renderLicenseJson(report, decision)
        : args.format === 'md'
          ? renderLicenseMarkdown(report, decision)
          : `${renderLicenseSummary(report, decision)}\n\n${renderLicenseTable(report, { all: args.all })}`;
    const text = rendered.endsWith('\n') ? rendered : `${rendered}\n`;

    if (args.output !== null) await writeFile(resolve(args.output), text);
    else await writeAll(process.stdout, text);

    return decision.exitCode;
  } catch (error) {
    if (
      error instanceof LicenseSourceError ||
      error instanceof LicensePolicyError ||
      error instanceof PolicyFileError
    ) {
      console.error(error.message);
      return LICENSE_EXIT.error;
    }
    console.error(`licenses could not run: ${error instanceof Error ? error.message : String(error)}`);
    return LICENSE_EXIT.error;
  }
}
