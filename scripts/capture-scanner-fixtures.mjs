#!/usr/bin/env node
/**
 * Regenerates the captured scanner output under tests/fixtures/output/.
 *
 * Every file in that tree is the real stdout of a real scanner binary run
 * against tests/fixtures/scan (a planted-vulnerability tree) or
 * tests/fixtures/scan-deps (a lockfile pinning vulnerable packages). Run this
 * after upgrading a scanner, then re-read the parser tests' expected numbers
 * against the new capture.
 *
 *   node scripts/capture-scanner-fixtures.mjs            # capture what is installed
 *   node scripts/capture-scanner-fixtures.mjs --require-all
 *
 * Binaries that are not on PATH are reported and skipped; `--require-all` makes
 * a missing binary a failure instead. Tools whose output cannot be captured
 * without an account, a live model or a kernel are not listed here at all: their
 * fixtures live under tests/fixtures/documentation/ and say so.
 *
 * Three things vary between runs and carry no parsing signal, so they are
 * replaced by placeholders: the absolute path of the checkout, timestamps, and
 * per-run UUIDs. A re-capture then diffs only where a tool's output changed.
 */

import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(root, 'tests', 'fixtures', 'output');
const SCAN = 'tests/fixtures/scan';
const SCAN_DEPS = 'tests/fixtures/scan-deps';

/**
 * One entry per captured scanner.
 *
 * `args` are the arguments the adapter itself uses (see src/scanners/), so the
 * capture exercises the same code path the product does. `accept` lists the
 * exit codes that mean "the scan ran": bandit and checkov exit non-zero when
 * they find something.
 */
const CAPTURES = [
  {
    tool: 'opengrep',
    version: ['--version'],
    args: [
      'scan',
      '--config', 'p/python',
      '--config', 'p/secrets',
      '--json', '--no-git-ignore', '--quiet',
      SCAN,
    ],
    stdout: 'opengrep.json',
    stderr: 'opengrep.stderr',
    accept: [0],
    // Opengrep's compiled-in default ignore list skips any path with a `tests/`
    // component, so its capture runs against a byte-identical copy of the tree
    // outside the repository, and the copy's path is rewritten back to the
    // fixture path below. Without the copy the capture is an empty result set.
    copyOutsideRepo: SCAN,
  },
  {
    tool: 'bearer',
    version: ['version'],
    args: [
      'scan', SCAN,
      '--format', 'json', '--report', 'security',
      '--exit-code', '0', '--quiet', '--hide-progress-bar', '--disable-version-check',
    ],
    stdout: 'bearer.json',
    accept: [0],
  },
  {
    tool: 'bandit',
    version: ['--version'],
    args: ['-r', SCAN, '-f', 'json'],
    stdout: 'bandit.json',
    accept: [0, 1],
  },
  {
    tool: 'trivy',
    version: ['--version'],
    args: ['fs', '--scanners', 'misconfig,secret', '--format', 'json', '--quiet', SCAN],
    stdout: 'trivy.json',
    stderr: 'trivy.stderr',
    accept: [0],
  },
  {
    tool: 'betterleaks',
    version: ['version'],
    args: [
      'detect', '--source', SCAN, '--no-git',
      '--report-format', 'json', '--report-path', 'report', '--exit-code', '0',
      '--no-banner', '--redact',
    ],
    // betterleaks writes its report to a file rather than stdout; the report is
    // the capture, so it is read back by name.
    reportPath: 'report',
    reportFile: 'betterleaks.json',
    accept: [0],
  },
  {
    tool: 'trufflehog',
    version: ['--version'],
    args: [
      'filesystem', SCAN, '--json', '--no-verification', '--no-update',
      '--results=verified,unverified,unknown,filtered_unverified',
    ],
    stdout: 'trufflehog.jsonl',
    accept: [0],
  },
  {
    tool: 'checkov',
    version: ['--version'],
    args: ['-d', SCAN, '--output', 'json', '--compact', '--soft-fail'],
    stdout: 'checkov.json',
    stderr: 'checkov.stderr',
    accept: [0],
  },
  {
    tool: 'grype',
    version: ['--version'],
    args: [`dir:${SCAN_DEPS}`, '-o', 'json', '--quiet'],
    stdout: 'grype.json',
    stderr: 'grype.stderr',
    accept: [0],
  },
];

const requireAll = process.argv.includes('--require-all');

const byKey = (items, key) =>
  [...items].sort((a, b) => {
    const ka = key(a);
    const kb = key(b);
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });

/**
 * Removes ordering that a tool produces from unordered collections (Python and
 * Go map iteration) and per-run timings. The findings, severities, paths and
 * lines are untouched; only the sequence within a document is fixed.
 */
const NORMALISE = {
  opengrep(text) {
    const doc = JSON.parse(text);
    doc.time = { scrubbed: 'timings vary between runs' };
    doc.results = byKey(doc.results ?? [], (r) => `${r.path}:${r.start?.line}:${r.check_id}`);
    doc.paths = { scanned: [...(doc.paths?.scanned ?? [])].sort() };
    return JSON.stringify(doc, null, 2);
  },
  bearer(text) {
    const doc = JSON.parse(text);
    for (const [severity, group] of Object.entries(doc)) {
      if (!Array.isArray(group)) continue;
      // Zero-padded so `:8` sorts before `:12`; a plain string sort would
      // order them by first digit and look like a parser bug in the diff.
      doc[severity] = byKey(group, (r) => `${r.filename}:${String(r.line_number ?? 0).padStart(6, '0')}:${r.id}`);
    }
    return JSON.stringify(doc, null, 2);
  },
  betterleaks(text) {
    const doc = JSON.parse(text);
    return JSON.stringify(
      byKey(doc, (r) => `${r.File}:${r.StartLine}:${r.StartColumn}:${r.RuleID}`),
      null,
      2
    );
  },
  checkov(text) {
    const doc = JSON.parse(text);
    for (const report of doc) {
      for (const group of ['passed_checks', 'failed_checks']) {
        const checks = report.results?.[group];
        if (!Array.isArray(checks)) continue;
        for (const check of checks) check.check_result?.evaluated_keys?.sort?.();
        report.results[group] = byKey(checks, (c) => `${c.file_path}:${c.check_id}:${c.resource}`);
      }
    }
    return JSON.stringify(byKey(doc, (r) => r.check_type), null, 2);
  },
};

/** Replaces the run-specific parts of a capture with fixed placeholders. */
function scrub(text, replacements) {
  let out = text;
  for (const [from, to] of replacements) out = out.split(from).join(to);
  return out
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<uuid>')
    .replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z/g, '<timestamp>')
    .replace(/\/home\/[a-z0-9._-]+\//g, '~/');
}

function version(binary, args) {
  const result = spawnSync(binary, args, { cwd: root, encoding: 'utf8', timeout: 120_000 });
  const text = `${result.stdout ?? ''}${result.stderr ?? ''}`.trim().split('\n')[0] ?? '';
  return result.status === 0 ? text : null;
}

const versions = {};
const missing = [];
let captured = 0;

for (const capture of CAPTURES) {
  const binary = capture.tool;
  const installed = version(binary, capture.version);
  if (!installed) {
    missing.push(binary);
    console.warn(`- ${binary}: not on PATH, skipped`);
    continue;
  }

  const dir = join(outDir, capture.tool);
  mkdirSync(dir, { recursive: true });

  // A copy outside the repository, for tools that ignore part of the tree by
  // path. Copies are byte-identical, so the findings are the same.
  let copyRoot;
  const replacements = [[root, '.']];
  if (capture.copyOutsideRepo) {
    copyRoot = mkdtempSync(join(tmpdir(), 'arniko-capture-'));
    cpSync(join(root, capture.copyOutsideRepo), join(copyRoot, 'scan'), { recursive: true });
    replacements.push([copyRoot, dirname(capture.copyOutsideRepo)]);
  }

  const args = capture.args.map((arg) => {
    if (arg === 'report') return join(dir, capture.reportFile);
    if (copyRoot && arg === capture.copyOutsideRepo) return join(copyRoot, 'scan');
    return arg;
  });

  const result = spawnSync(binary, args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  });
  if (copyRoot) rmSync(copyRoot, { recursive: true, force: true });
  if (result.error) throw result.error;

  if (!capture.accept.includes(result.status)) {
    throw new Error(
      `${binary} exited ${result.status}, which this capture does not accept:\n${result.stderr}`
    );
  }

  const stdout = capture.reportFile ? '' : (result.stdout ?? '');
  if (!capture.reportFile && stdout.trim() === '') {
    throw new Error(`${binary} produced no output; the capture would be a false clean result`);
  }
  const normalise = NORMALISE[binary];
  const tidy = (text) => (normalise ? normalise(text) : text);

  if (capture.reportFile) {
    const file = join(dir, capture.reportFile);
    writeFileSync(file, tidy(scrub(readFileSync(file, 'utf8'), replacements)));
  }
  if (capture.stdout) writeFileSync(join(dir, capture.stdout), tidy(scrub(stdout, replacements)));
  if (capture.stderr) writeFileSync(join(dir, capture.stderr), scrub(result.stderr ?? '', replacements));

  versions[binary] = installed;
  captured++;
  console.log(`- ${binary}: ${installed} → ${relative(root, dir)}/`);
}

// Versions from a previous run are kept for tools that were not installed this
// time, so capturing one scanner on a laptop does not forget the rest. A tool
// that left the product drops out because it no longer has a CAPTURES entry.
let previousVersions = {};
try {
  previousVersions = JSON.parse(readFileSync(join(outDir, 'versions.json'), 'utf8')).tools ?? {};
} catch {
  previousVersions = {};
}
const known = new Set(CAPTURES.map((capture) => capture.tool));
const merged = Object.fromEntries(
  [...known].filter((tool) => versions[tool] ?? previousVersions[tool]).map((tool) => [tool, versions[tool] ?? previousVersions[tool]])
);

writeFileSync(
  join(outDir, 'versions.json'),
  `${JSON.stringify(
    {
      note: 'Written by scripts/capture-scanner-fixtures.mjs. Re-run it after upgrading a scanner.',
      targets: [SCAN, SCAN_DEPS],
      tools: merged,
    },
    null,
    2
  )}\n`
);

console.log(`\n${captured}/${CAPTURES.length} captures written to tests/fixtures/output/.`);
if (missing.length > 0) {
  console.log(`Not installed: ${missing.join(', ')}`);
  if (requireAll) process.exitCode = 1;
}
