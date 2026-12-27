#!/usr/bin/env tsx
/**
 * The command line over the self supply-chain checks.
 *
 *   pnpm supplychain check                 pins + version drift + tags + local scorecard
 *   pnpm supplychain pins                  actions, dependencies and lockfiles
 *   pnpm supplychain drift [--sbom PATH]   declared versions against package.json
 *   pnpm supplychain tags                  release tags against the version they name
 *   pnpm supplychain scorecard             the local ten-check scorecard
 *   pnpm supplychain sbom [--output PATH]  write the project's own CycloneDX SBOM
 *   pnpm supplychain checksums [--dir D]   write SHA256SUMS over the release artifacts
 *   pnpm supplychain sign [--dir D]        sign SHA256SUMS with the Ed25519 release key
 *   pnpm supplychain verify [--dir D]      verify the signature and every artifact
 *
 * The signing key comes from ARNIKO_RELEASE_SIGNING_KEY (PEM) or
 * ARNIKO_RELEASE_SIGNING_KEY_FILE. Verification reads ARNIKO_RELEASE_PUBLIC_KEY,
 * ARNIKO_RELEASE_PUBLIC_KEY_FILE or SHA256SUMS.pub in the release directory.
 */

import { execFileSync } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import {
  ARNIKO_VERSION_SOURCES,
  CHECKSUMS_FILE,
  checkManifestPins,
  checkWorkflowPins,
  checksumsForDirectory,
  detectTagDrift,
  detectVersionDrift,
  diskFiles,
  generateSelfSbom,
  makeReport,
  readPackageVersion,
  ReleaseKeyError,
  runScorecard,
  serialiseSbom,
  signReleaseDirectory,
  timestampFromEnv,
  validateSbomStructure,
  verifyReleaseDirectory,
  type CheckFinding,
  type CheckReport,
} from '../src/supplychain/index.js';

const root = process.cwd();

function option(name: string): string | null {
  const index = process.argv.indexOf(`--${name}`);
  return index === -1 ? null : (process.argv[index + 1] ?? null);
}

function printFindings(findings: CheckFinding[]): void {
  for (const finding of findings) {
    const where = finding.file ? ` ${finding.file}${finding.line ? `:${finding.line}` : ''}` : '';
    console.log(`[${finding.severity}] ${finding.rule}${where} ${finding.message}`);
  }
}

function printReport(label: string, report: CheckReport): void {
  printFindings(report.findings);
  const errors = report.findings.filter((finding) => finding.severity === 'error').length;
  const warnings = report.findings.filter((finding) => finding.severity === 'warning').length;
  console.log(`${label}: ${report.ok ? 'ok' : 'FAILED'} (${errors} error(s), ${warnings} warning(s))`);
}

async function workflowFiles() {
  const files = diskFiles(root);
  const paths = (await files.list('.github/workflows')).filter((path) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(path));
  const out: Array<{ path: string; text: string }> = [];
  for (const path of paths) {
    const text = await files.read(path);
    if (text !== null) out.push({ path, text });
  }
  return out;
}

async function runPins(): Promise<CheckReport> {
  const files = diskFiles(root);
  const workflows = await workflowFiles();
  const workflowPins = checkWorkflowPins(workflows);
  const lockfiles = (await files.list('')).filter((path) => !path.includes('/') && /(pnpm-lock\.yaml|package-lock\.json|yarn\.lock|Cargo\.lock)$/.test(path));
  const dockerfiles: Array<{ path: string; text: string }> = [];
  for (const path of (await files.list('')).filter((name) => !name.includes('/') && /^Dockerfile/.test(name))) {
    const text = await files.read(path);
    if (text !== null) dockerfiles.push({ path, text });
  }
  const manifestPins = checkManifestPins({
    packageJson: await files.read('package.json'),
    cargoToml: await files.read('Cargo.toml'),
    lockfiles,
    dockerfiles,
  });
  const findings = [...workflowPins.findings, ...manifestPins.findings];
  return { ok: workflowPins.ok && manifestPins.ok, findings };
}

async function runDrift(): Promise<CheckReport> {
  const files = diskFiles(root);
  const sbomPath = option('sbom');
  const report = await detectVersionDrift({ files, sources: ARNIKO_VERSION_SOURCES, ...(sbomPath ? { sbomPath } : {}) });
  console.log(`drift: canonical ${report.canonical ?? 'unknown'} from ${ARNIKO_VERSION_SOURCES.length} other source(s)`);
  return report;
}

function gitLines(args: string[]): string[] | null {
  try {
    return execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '');
  } catch {
    return null;
  }
}

async function runTags(): Promise<CheckReport> {
  const names = gitLines(['tag', '--list']);
  if (names === null) {
    console.log('tags: skipped (not a git checkout)');
    return makeReport([{ rule: 'tags/no-git', severity: 'warning', message: 'not a git checkout, so release tags were not checked' }]);
  }
  const canonical = await readPackageVersion(diskFiles(root));
  const tags = names.map((tag) => {
    let version: string | null = null;
    try {
      const text = execFileSync('git', ['show', `${tag}:package.json`], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      const parsed = JSON.parse(text) as { version?: unknown };
      version = typeof parsed.version === 'string' ? parsed.version : null;
    } catch {
      version = null;
    }
    let onMain = false;
    try {
      execFileSync('git', ['merge-base', '--is-ancestor', tag, 'HEAD'], { cwd: root, stdio: 'ignore' });
      onMain = true;
    } catch {
      onMain = false;
    }
    return { tag, version, onMain };
  });
  const report = detectTagDrift({ canonical, tags });
  console.log(`tags: ${tags.length} tag(s) checked against package.json ${canonical ?? 'unknown'}`);
  return report;
}

async function runScorecardCommand() {
  const report = await runScorecard(diskFiles(root));
  for (const check of report.checks) {
    console.log(`${check.passed ? 'pass' : 'FAIL'} ${check.id} — ${check.detail}`);
  }
  console.log(`scorecard: ${report.score}/${report.max} (gate ${report.threshold}) ${report.passed ? 'pass' : 'FAIL'} — local approximation, not the official OpenSSF Scorecard`);
  return report;
}

async function runSbom(): Promise<void> {
  const output = resolve(option('output') ?? join('dist-pkg', 'sbom.cdx.json'));
  let packageVersion: string | undefined;
  try {
    packageVersion = (JSON.parse(await readFile(join(root, 'package.json'), 'utf8')) as { version?: string }).version;
  } catch {
    packageVersion = undefined;
  }
  const timestamp = timestampFromEnv() ?? commitTimestamp() ?? new Date(0);
  const document = await generateSelfSbom({ root, timestamp, ...(packageVersion ? { toolVersion: packageVersion } : {}) });
  const validation = validateSbomStructure(document);
  if (!validation.ok) {
    console.error('sbom: the generated document is not valid:');
    for (const error of validation.errors) console.error(`  ${error}`);
    process.exitCode = 1;
    return;
  }
  await mkdir(dirname(output), { recursive: true });
  await writeFile(output, serialiseSbom(document));
  console.log(`sbom: ${document.components.length} components, root ${document.metadata.component.name}@${document.metadata.component.version}, serial ${document.serialNumber}`);
  console.log(`sbom: wrote ${output} (timestamp ${document.metadata.timestamp})`);
}

function commitTimestamp(): Date | null {
  try {
    const seconds = execFileSync('git', ['log', '-1', '--format=%ct'], { cwd: root, encoding: 'utf8' }).trim();
    return /^\d+$/.test(seconds) ? new Date(Number(seconds) * 1000) : null;
  } catch {
    return null;
  }
}

async function runChecksums(): Promise<void> {
  const dir = resolve(option('dir') ?? 'dist-pkg');
  const { checksums, artifacts } = await checksumsForDirectory(dir);
  await writeFile(join(dir, CHECKSUMS_FILE), checksums);
  console.log(`checksums: ${artifacts.length} artifact(s) in ${dir}`);
  for (const name of artifacts) console.log(`  ${name}`);
}

async function runSign(): Promise<void> {
  const dir = resolve(option('dir') ?? 'dist-pkg');
  try {
    const signed = await signReleaseDirectory(dir);
    console.log(`sign: ${signed.artifacts.length} artifact(s) signed into ${CHECKSUMS_FILE}, signature ${signed.signature.slice(0, 16)}…`);
    console.log(`sign: public key written to SHA256SUMS.pub (${signed.publicKey.trim().split('\n')[0]})`);
  } catch (error) {
    if (error instanceof ReleaseKeyError) {
      console.error(`sign: ${error.message}`);
      process.exitCode = 1;
      return;
    }
    throw error;
  }
}

async function runVerify(): Promise<void> {
  const dir = resolve(option('dir') ?? 'dist-pkg');
  const report = await verifyReleaseDirectory(dir);
  printReport('verify', report);
  if (!report.ok) process.exitCode = 1;
}

async function main(): Promise<void> {
  const command = process.argv[2] ?? 'check';
  switch (command) {
    case 'check': {
      const pins = await runPins();
      const drift = await runDrift();
      const tags = await runTags();
      const scorecard = await runScorecardCommand();
      console.log('');
      printReport('pins', pins);
      printReport('drift', drift);
      printReport('tags', tags);
      if (!pins.ok || !drift.ok || !tags.ok || !scorecard.passed) process.exitCode = 1;
      return;
    }
    case 'tags': {
      const report = await runTags();
      printReport('tags', report);
      if (!report.ok) process.exitCode = 1;
      return;
    }
    case 'pins': {
      const report = await runPins();
      printReport('pins', report);
      if (!report.ok) process.exitCode = 1;
      return;
    }
    case 'drift': {
      const report = await runDrift();
      printReport('drift', report);
      if (!report.ok) process.exitCode = 1;
      return;
    }
    case 'scorecard': {
      const report = await runScorecardCommand();
      if (!report.passed) process.exitCode = 1;
      return;
    }
    case 'sbom':
      await runSbom();
      return;
    case 'checksums':
      await runChecksums();
      return;
    case 'sign':
      await runSign();
      return;
    case 'verify':
      await runVerify();
      return;
    case '-h':
    case '--help':
    case 'help':
      console.log('commands: check, pins, drift, tags, scorecard, sbom, checksums, sign, verify');
      return;
    default:
      console.error(`supplychain: unknown command ${command} (try --help)`);
      process.exitCode = 3;
  }
}

await main();
