/**
 * `arniko bundle` — build, verify, install and activate an air-gapped bundle.
 *
 * Each command does one checkable thing. `build` is the only writer of an
 * archive, `verify` is the only thing that decides whether one can be trusted,
 * `install` writes a verified tree, and `env` prints the shell block that points
 * the existing CLI settings at it. The output is plain text so a change record
 * can paste it, with `--json` where a machine reads it.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import type { KeyObject } from 'node:crypto';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildBundle, type BundleSource } from './build.js';
import { generateKeyPair, parsePrivateKey, parsePublicKey, publicKeyHex } from './keys.js';
import { installBundle } from './install.js';
import { bundleEnvironment, renderBundleEnvironment, resolveBundleResources } from './resources.js';
import { describeIssues, BundleError } from './types.js';
import { verifyBundle } from './verify.js';

interface Parsed {
  action: string;
  values: Map<string, string[]>;
  flags: Set<string>;
  positionals: string[];
}

const BOOLEAN_FLAGS = new Set(['json', 'no-gzip', 'force', 'help']);
const VALUE_FLAGS = new Set(['out', 'key', 'rules', 'database', 'feeds', 'secrets-pack', 'sbom', 'asset', 'created-at', 'trust', 'dest']);

function parse(argv: string[]): Parsed {
  const parsed: Parsed = { action: argv[0] ?? 'help', values: new Map(), flags: new Set(), positionals: [] };
  for (let index = 1; index < argv.length; index += 1) {
    const arg = argv[index] as string;
    if (!arg.startsWith('--')) {
      parsed.positionals.push(arg);
      continue;
    }
    const body = arg.slice(2);
    const equals = body.indexOf('=');
    const name = equals === -1 ? body : body.slice(0, equals);
    const inline = equals === -1 ? undefined : body.slice(equals + 1);
    if (BOOLEAN_FLAGS.has(name)) {
      if (inline !== undefined) throw new Error(`--${name} takes no value`);
      parsed.flags.add(name);
      continue;
    }
    if (!VALUE_FLAGS.has(name)) throw new Error(`Unknown option: --${name}`);
    const value = inline ?? argv[index + 1];
    if (value === undefined) throw new Error(`--${name} needs a value`);
    if (inline === undefined) index += 1;
    parsed.values.set(name, [...(parsed.values.get(name) ?? []), value]);
  }
  return parsed;
}

function one(parsed: Parsed, name: string): string | null {
  return parsed.values.get(name)?.[0] ?? null;
}

function many(parsed: Parsed, name: string): string[] {
  return parsed.values.get(name) ?? [];
}

function splitSource(spec: string): BundleSource {
  const at = spec.indexOf('=');
  if (at <= 0) return { source: spec };
  return { source: spec.slice(0, at), path: spec.slice(at + 1) };
}

function packageVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(fileURLToPath(new URL('../../package.json', import.meta.url)), 'utf8')) as { version?: string };
    return pkg.version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

function trustKeys(parsed: Parsed): KeyObject[] {
  const specs = [...many(parsed, 'trust'), ...(process.env['ARNIKO_BUNDLE_TRUST'] ?? '').split(',')].map((spec) => spec.trim()).filter(Boolean);
  return specs.map((spec) => parsePublicKey(spec));
}

function signKey(parsed: Parsed): KeyObject {
  const spec = one(parsed, 'key') ?? process.env['ARNIKO_BUNDLE_KEY'] ?? null;
  if (spec === null || spec === '') throw new Error('--key <pem-file|pem|hex-seed> is required, or ARNIKO_BUNDLE_KEY');
  return parsePrivateKey(spec);
}

const HELP = `arniko bundle <command>

  keygen   --out <dir>                     write a signing key and its public half
  build    --out <archive> --key <key>     package rules, databases, feeds, SBOM and assets
             [--rules <dir>[=<path>]]... [--database <file>[=<path>]]...
             [--feeds <dir>] [--secrets-pack <file>] [--sbom <file>]
             [--asset <file-or-dir>[=<path>]]... [--created-at <iso>] [--no-gzip] [--json]
  verify   <archive> --trust <key>...      check the signature and every digest
  inspect  <archive>                      show what a bundle claims, and whether its signature is sound
  install  <archive> --dest <dir> --trust <key>... [--force]
  env      <installed-dir>                 print the shell block that points the CLI at it

  A trust key is 64 hex characters or a PEM file. The signer key inside a bundle
  is a claim; only a key you pin decides trust.
`;

function handleKeygen(parsed: Parsed): number {
  const out = resolve(one(parsed, 'out') ?? 'arniko-bundle-keys');
  mkdirSync(out, { recursive: true });
  const { privateKeyPem, publicKeyHex: publicHex } = generateKeyPair();
  const privatePath = join(out, 'bundle-signing-key.pem');
  const publicPath = join(out, 'bundle-signing-key.pub');
  writeFileSync(privatePath, privateKeyPem, { mode: 0o600 });
  writeFileSync(publicPath, `${publicHex}\n`, { mode: 0o644 });
  process.stdout.write(`private key  ${privatePath} (mode 0600, never copy it to the air-gapped host)\n`);
  process.stdout.write(`public key   ${publicPath}\n${publicHex}\n`);
  return 0;
}

function handleBuild(parsed: Parsed): number {
  const out = one(parsed, 'out');
  if (out === null) throw new Error('build needs --out <archive>');
  const explicitCreatedAt = one(parsed, 'created-at');
  const epoch = process.env['SOURCE_DATE_EPOCH'];
  const fromEpoch = epoch === undefined || epoch === '' ? null : new Date(Number(epoch) * 1000);
  if (fromEpoch !== null && Number.isNaN(fromEpoch.getTime())) throw new Error(`SOURCE_DATE_EPOCH '${epoch}' is not a number of seconds`);
  const createdAt = explicitCreatedAt ?? fromEpoch?.toISOString() ?? null;

  const result = buildBundle({
    out,
    privateKey: signKey(parsed),
    arnikoVersion: packageVersion(),
    rules: many(parsed, 'rules').map(splitSource),
    databases: many(parsed, 'database').map(splitSource),
    assets: many(parsed, 'asset').map(splitSource),
    ...(one(parsed, 'feeds') === null ? {} : { feeds: splitSource(one(parsed, 'feeds') as string) }),
    ...(one(parsed, 'secrets-pack') === null ? {} : { secretsPack: splitSource(one(parsed, 'secrets-pack') as string) }),
    ...(one(parsed, 'sbom') === null ? {} : { sbom: splitSource(one(parsed, 'sbom') as string) }),
    createdAt,
    ...(parsed.flags.has('no-gzip') ? { gzip: false } : {}),
  });

  if (parsed.flags.has('json')) {
    process.stdout.write(`${JSON.stringify({ archive: result.archive, bytes: result.bytes, manifest: result.manifest }, null, 2)}\n`);
  } else {
    process.stdout.write(`wrote ${result.archive} (${result.bytes} bytes, ${result.manifest.files.length} files)\n`);
    process.stdout.write(`signer       ${publicKeyHex(signKey(parsed))}\n`);
    process.stdout.write(`resources    ${result.manifest.resources.rules.length} rule(s), ${result.manifest.resources.databases.length} database(s), feeds ${result.manifest.resources.feeds ?? 'none'}, SBOM ${result.manifest.resources.sbom ?? 'none'}\n`);
  }
  return 0;
}

function handleVerify(parsed: Parsed): number {
  const archive = parsed.positionals[0];
  if (archive === undefined) throw new Error('verify needs an archive');
  const keys = trustKeys(parsed);
  const outcome = verifyBundle(readFileSync(archive), { trustedKeys: keys });
  if (parsed.flags.has('json')) {
    process.stdout.write(`${JSON.stringify({ ok: outcome.ok, issues: outcome.issues, signer: outcome.signer, counted: outcome.counted }, null, 2)}\n`);
    return outcome.ok ? 0 : 1;
  }
  if (!outcome.ok) {
    process.stderr.write(`refused ${archive}\n${describeIssues(outcome.issues)}\n`);
    return 1;
  }
  process.stdout.write(`verified ${archive}: ${outcome.counted} files, signed by ${outcome.signer.id} (pinned)\n`);
  return 0;
}

function handleInspect(parsed: Parsed): number {
  const archive = parsed.positionals[0];
  if (archive === undefined) throw new Error('inspect needs an archive');
  const outcome = verifyBundle(readFileSync(archive), { trustedKeys: [] });
  if (parsed.flags.has('json')) {
    process.stdout.write(`${JSON.stringify({ manifest: outcome.manifest, signer: outcome.signer, issues: outcome.issues }, null, 2)}\n`);
    return 0;
  }
  const manifest = outcome.manifest;
  if (manifest === null) {
    process.stderr.write(`${describeIssues(outcome.issues)}\n`);
    return 1;
  }
  process.stdout.write(`format        ${manifest.format}\n`);
  process.stdout.write(`arniko        ${manifest.arnikoVersion}\n`);
  process.stdout.write(`created       ${manifest.createdAt ?? 'not recorded (reproducible build)'}\n`);
  process.stdout.write(`files         ${manifest.files.length}\n`);
  process.stdout.write(`rules         ${manifest.resources.rules.join(', ') || 'none'}\n`);
  process.stdout.write(`databases     ${manifest.resources.databases.join(', ') || 'none'}\n`);
  process.stdout.write(`feeds         ${manifest.resources.feeds ?? 'none'}\n`);
  process.stdout.write(`secrets pack  ${manifest.resources.secretsPack ?? 'none'}\n`);
  process.stdout.write(`SBOM          ${manifest.resources.sbom ?? 'none'}\n`);
  process.stdout.write(`signer        ${outcome.signer.id ?? 'none'}\n`);
  process.stdout.write(`signature     ${outcome.signer.reason ?? 'valid for the signer key'}\n`);
  process.stdout.write(`trust         not decided here; pass --trust to verify\n`);
  return 0;
}

function handleInstall(parsed: Parsed): number {
  const archive = parsed.positionals[0];
  const dest = one(parsed, 'dest');
  if (archive === undefined || dest === null) throw new Error('install needs an archive and --dest <dir>');
  const result = installBundle(readFileSync(archive), {
    dest,
    trustedKeys: trustKeys(parsed),
    ...(parsed.flags.has('force') ? { force: true } : {}),
  });
  process.stdout.write(`installed ${archive} at ${result.dir}\n`);
  process.stdout.write(renderBundleEnvironment(result.environment));
  process.stdout.write(`source ${join(result.dir, 'bundle.env')} to point this shell at it\n`);
  return 0;
}

function handleEnv(parsed: Parsed): number {
  const dir = parsed.positionals[0];
  if (dir === undefined) throw new Error('env needs an installed bundle directory');
  const resolved = resolveBundleResources(dir);
  process.stdout.write(renderBundleEnvironment(bundleEnvironment(resolved)));
  return 0;
}

/** The command entry point, called from `src/cli.ts`. */
export function handleBundleCommand(argv: string[]): number {
  try {
    // A leading flag is a request about the command as a whole, not a
    // subcommand: `arniko bundle --help`, and a flag typo that has to be
    // refused by the flag parser rather than read as a command name.
    const words = argv.length > 0 && (argv[0] as string).startsWith('-') ? ['help', ...argv] : argv;
    const parsed = parse(words);
    if (parsed.flags.has('help')) {
      process.stdout.write(HELP);
      return 0;
    }
    switch (parsed.action) {
      case 'keygen':
        return handleKeygen(parsed);
      case 'build':
        return handleBuild(parsed);
      case 'verify':
        return handleVerify(parsed);
      case 'inspect':
        return handleInspect(parsed);
      case 'install':
        return handleInstall(parsed);
      case 'env':
        return handleEnv(parsed);
      case 'help':
      case '--help':
      case '-h':
        process.stdout.write(HELP);
        return 0;
      default:
        if (parsed.action.startsWith('-')) {
          process.stderr.write(`Unknown option: ${parsed.action}\n${HELP}`);
        } else {
          process.stderr.write(`unknown bundle command '${parsed.action}'\n${HELP}`);
        }
        return 2;
    }
  } catch (error) {
    if (error instanceof BundleError) {
      process.stderr.write(`${error.message}\n`);
      return 1;
    }
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }
}
