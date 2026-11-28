#!/usr/bin/env node
/**
 * Regenerate the coverage tables in docs/iac-coverage.md from the pack itself.
 *
 * The pack is the only source of truth for what is covered. A table written by
 * hand drifts the first time someone adds a check, and a stale coverage number is
 * worse than no number: it is a claim about what the tool checks that nothing
 * behind it supports.
 *
 *   node scripts/iac-coverage.mjs          rewrite the tables
 *   node scripts/iac-coverage.mjs --check  exit 1 when the document is stale
 */

import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOC = path.join(ROOT, 'docs', 'iac-coverage.md');
const PACK = path.join(ROOT, 'rules', 'iac');

const ORDER = ['arm', 'cloudformation', 'dockerfile', 'gcp-asset', 'iam', 'kubernetes', 'terraform'];

/**
 * Checkov's own check counts per framework, measured at commit deeca7d.
 *
 * IAM policy documents have no row because Checkov has no such framework: it
 * reads a policy document as a data source inside a Terraform file, and its
 * checks for one are counted under Terraform. ARM and Cloud Asset Inventory have
 * none because the source study measured them inside a group it reported as
 * "others (arm, bicep, ansible, helm, kustomize, …) ~450" rather than one count
 * per framework. Those rows are null so this table says that rather than dividing
 * by a number that does not exist.
 */
const CHECKOV_TOTAL = { arm: null, cloudformation: 159, dockerfile: 13, 'gcp-asset': null, iam: null, kubernetes: 125, terraform: 1021 };

/** The framework as its vendor spells it, not as the pack's enum does. */
const LABEL = {
  arm: 'ARM template and Azure export',
  cloudformation: 'CloudFormation',
  dockerfile: 'Dockerfile',
  'gcp-asset': 'Cloud Asset Inventory export',
  iam: 'IAM policy and RBAC document',
  kubernetes: 'Kubernetes',
  terraform: 'Terraform',
};

const COUNTS_START = '<!-- coverage:counts:start -->';
const COUNTS_END = '<!-- coverage:counts:end -->';
const CHECKS_START = '<!-- coverage:checks:start -->';
const CHECKS_END = '<!-- coverage:checks:end -->';

export function loadPack(directory = PACK) {
  const checks = [];
  for (const file of readdirSync(directory).filter((entry) => entry.endsWith('.yml')).sort()) {
    const parsed = parseYaml(readFileSync(path.join(directory, file), 'utf8'));
    for (const check of parsed?.checks ?? []) checks.push({ ...check, file });
  }
  return checks;
}

function share(mine, theirs) {
  const value = (mine / theirs) * 100;
  if (value === 0) return '0%';
  return value < 1 ? `${value.toFixed(1)}%` : `${value.toFixed(value < 10 ? 1 : 0)}%`;
}

export function renderCounts(checks) {
  const counts = {};
  for (const check of checks) counts[check.framework] = (counts[check.framework] ?? 0) + 1;
  const total = checks.length;
  const checkov = ORDER.reduce((sum, framework) => sum + (CHECKOV_TOTAL[framework] ?? 0), 0);
  const withCounterpart = checks.filter((check) => CHECKOV_TOTAL[check.framework] !== null);

  const lines = [
    '| Framework | Checkov | Arniko | Share |',
    '|---|---|---|---|',
    ...ORDER.map((framework) => {
      const theirs = CHECKOV_TOTAL[framework];
      const mine = counts[framework] ?? 0;
      return `| ${LABEL[framework]} | ${theirs === null ? '—' : theirs} | ${mine} | ${theirs === null ? '—' : share(mine, theirs)} |`;
    }),
    // The total's share is measured against the frameworks Checkov counts, so a
    // pack file it has no counterpart for cannot inflate it.
    `| **Total** | **${checkov}** | **${total}** | **${share(withCounterpart.length, checkov)}** |`,
  ];
  return lines.join('\n');
}

export function renderChecks(checks) {
  const sorted = [...checks].sort((a, b) => {
    const byFramework = ORDER.indexOf(a.framework) - ORDER.indexOf(b.framework);
    return byFramework !== 0 ? byFramework : a.id.localeCompare(b.id);
  });
  const lines = [
    '| Check | Checkov | Framework | Severity | Category | Resource types |',
    '|---|---|---|---|---|---|',
    ...sorted.map(
      (check) =>
        `| \`${check.id}\` | ${check.checkov ?? '—'} | ${check.framework} | ${check.severity} | ${check.category} | ${check.resource_types.map((type) => `\`${type}\``).join(', ')} |`,
    ),
  ];
  return lines.join('\n');
}

function between(text, start, end) {
  const from = text.indexOf(start);
  const to = text.indexOf(end);
  if (from === -1 || to === -1) throw new Error(`docs/iac-coverage.md has lost its ${start} marker`);
  return text.slice(from + start.length, to);
}

export function rendered(checks) {
  return { counts: renderCounts(checks), checks: renderChecks(checks) };
}

const checks = loadPack();
const document = readFileSync(DOC, 'utf8');
const expected = rendered(checks);
const stale = [
  between(document, COUNTS_START, COUNTS_END).trim() !== expected.counts.trim() ? 'the count table' : null,
  between(document, CHECKS_START, CHECKS_END).trim() !== expected.checks.trim() ? 'the check table' : null,
].filter(Boolean);

if (process.argv.includes('--check')) {
  if (stale.length > 0) {
    console.error(`docs/iac-coverage.md is stale in ${stale.join(' and ')}; run node scripts/iac-coverage.mjs`);
    process.exit(1);
  }
  console.log(`docs/iac-coverage.md matches the ${checks.length}-check pack`);
} else {
  const withCounts = document.replace(
    new RegExp(`${COUNTS_START}[\\s\\S]*?${COUNTS_END}`),
    `${COUNTS_START}\n${expected.counts}\n${COUNTS_END}`,
  );
  const rebuilt = withCounts.replace(
    new RegExp(`${CHECKS_START}[\\s\\S]*?${CHECKS_END}`),
    `${CHECKS_START}\n${expected.checks}\n${CHECKS_END}`,
  );
  writeFileSync(DOC, rebuilt);
  console.log(`rewrote docs/iac-coverage.md for ${checks.length} checks`);
}
