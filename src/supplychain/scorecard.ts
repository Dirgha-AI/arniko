/**
 * A local scorecard, shaped like the questions an open-source supply-chain
 * review asks. It is not the OpenSSF Scorecard and it does not claim its
 * numbers: it reads this repository's own files, scores ten checks out of ten,
 * and gates at eight. The official tool queries a hosting platform's API for
 * branch protection and runs its own analyzers; nothing here can.
 *
 * What it does check, from files that are in the tree:
 *
 *  1. binary artifacts, with a reviewed allowlist
 *  2. branch-protection hints (owners, PR template, PR-triggered CI, concurrency)
 *  3. pinned actions, lockfiles and manifest specs
 *  4. signed releases (the signing code, the script and its documentation)
 *  5. a security policy
 *  6. workflow token permissions
 *  7. dangerous workflow patterns (untrusted interpolation, pull_request_target)
 *  8. a dependency update tool
 *  9. a self-SBOM path
 * 10. tests in CI
 *
 * A check that cannot be established from the files fails rather than passes,
 * so the score is a floor of what is visible, not a claim about what is true.
 */

import type { RepoFiles } from './files.js';
import { checkManifestPins, checkWorkflowPins, type WorkflowFile } from './pins.js';

export const SCORECARD_THRESHOLD = 8;
export const SCORECARD_MAX = 10;

/** Binaries that are reviewed and shipped on purpose. Every entry says why. */
export const BINARY_ALLOWLIST: Record<string, string> = {
  'wasm/lokahi_gate.wasm': 'the Lokahi policy gate compiled to wasm; it is a runtime asset with its source in this repository',
};

const BINARY_EXTENSIONS = new Set(['.exe', '.dll', '.so', '.dylib', '.node', '.class', '.jar', '.wasm', '.o', '.a', '.bin', '.msi']);

export interface ScorecardCheck {
  id: string;
  title: string;
  passed: boolean;
  detail: string;
}

export interface ScorecardReport {
  score: number;
  max: number;
  threshold: number;
  passed: boolean;
  checks: ScorecardCheck[];
}

async function workflowFiles(files: RepoFiles): Promise<WorkflowFile[]> {
  const paths = (await files.list('.github/workflows')).filter((path) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(path));
  const out: WorkflowFile[] = [];
  for (const path of paths) {
    const text = await files.read(path);
    if (text !== null) out.push({ path, text });
  }
  return out;
}

function extensionOf(path: string): string {
  const index = path.lastIndexOf('.');
  return index === -1 ? '' : path.slice(index).toLowerCase();
}

export function scorecardGate(report: ScorecardReport, threshold = SCORECARD_THRESHOLD): boolean {
  return report.score >= threshold;
}

export async function runScorecard(files: RepoFiles): Promise<ScorecardReport> {
  const checks: ScorecardCheck[] = [];
  const workflows = await workflowFiles(files);
  const allFiles = await files.list('');

  const unreviewedBinaries = allFiles.filter((path) => BINARY_EXTENSIONS.has(extensionOf(path)) && !(path in BINARY_ALLOWLIST));
  const missingAllowlisted = Object.keys(BINARY_ALLOWLIST).filter((path) => !allFiles.includes(path));
  checks.push({
    id: 'binary-artifacts',
    title: 'no unreviewed binary artifacts',
    passed: unreviewedBinaries.length === 0,
    detail:
      unreviewedBinaries.length === 0
        ? `${Object.keys(BINARY_ALLOWLIST).length} allowlisted, ${unreviewedBinaries.length} unreviewed${missingAllowlisted.length > 0 ? `; allowlisted but absent: ${missingAllowlisted.join(', ')}` : ''}`
        : `unreviewed binaries: ${unreviewedBinaries.slice(0, 5).join(', ')}${unreviewedBinaries.length > 5 ? ` (+${unreviewedBinaries.length - 5})` : ''}`,
  });

  const branchHints = {
    owners: (await files.exists('CODEOWNERS')) || (await files.exists('.github/CODEOWNERS')) || (await files.exists('docs/CODEOWNERS')),
    pullRequestTemplate: (await files.exists('.github/pull_request_template.md')) || (await files.exists('.github/PULL_REQUEST_TEMPLATE.md')),
    pullRequestCi: workflows.some((workflow) => /^\s{2,}pull_request\s*:/m.test(workflow.text) || /^\s{2,}pull_request_target\s*:/m.test(workflow.text)),
    concurrency: workflows.some((workflow) => /^concurrency:/m.test(workflow.text)),
  };
  checks.push({
    id: 'branch-protection-hints',
    title: 'branch-protection hints from configuration',
    passed: branchHints.owners && branchHints.pullRequestTemplate && branchHints.pullRequestCi && branchHints.concurrency,
    detail: `owners ${branchHints.owners ? 'yes' : 'no'}, PR template ${branchHints.pullRequestTemplate ? 'yes' : 'no'}, PR-triggered CI ${branchHints.pullRequestCi ? 'yes' : 'no'}, concurrency ${branchHints.concurrency ? 'yes' : 'no'} (hints only: branch protection itself is a hosting setting)`,
  });

  const workflowPins = checkWorkflowPins(workflows);
  const lockfiles = ['pnpm-lock.yaml', 'package-lock.json', 'yarn.lock', 'Cargo.lock'].filter((name) => allFiles.includes(name));
  const packageJson = await files.read('package.json');
  const cargoToml = await files.read('Cargo.toml');
  const dockerfiles: Array<{ path: string; text: string }> = [];
  for (const path of allFiles.filter((name) => /^Dockerfile/.test(name))) {
    const text = await files.read(path);
    if (text !== null) dockerfiles.push({ path, text });
  }
  const manifestPins = checkManifestPins({ packageJson, cargoToml, lockfiles, dockerfiles });
  const pinErrors = [...workflowPins.findings, ...manifestPins.findings].filter((finding) => finding.severity === 'error');
  checks.push({
    id: 'pinned-dependencies',
    title: 'actions, dependencies and lockfiles are pinned',
    passed: workflowPins.ok && manifestPins.ok && lockfiles.length > 0,
    detail:
      pinErrors.length === 0 && lockfiles.length > 0
        ? `actions pinned, lockfiles: ${lockfiles.join(', ')}`
        : `${pinErrors.length} pin error(s)${lockfiles.length === 0 ? ', no lockfile' : ''}${pinErrors[0] ? `: ${pinErrors[0].message}` : ''}`,
  });

  const signScript = await files.exists('scripts/supplychain.ts');
  const signCode = await files.exists('src/supplychain/sign.ts');
  const signDocs = ((await files.read('docs/supply-chain.md')) ?? '').toLowerCase().includes('sign');
  checks.push({
    id: 'signed-releases',
    title: 'release artifacts are signed',
    passed: signScript && signCode && signDocs,
    detail: `signing code ${signCode ? 'yes' : 'no'}, release script ${signScript ? 'yes' : 'no'}, documented ${signDocs ? 'yes' : 'no'}`,
  });

  const securityPolicy = (await files.read('SECURITY.md')) ?? '';
  checks.push({
    id: 'security-policy',
    title: 'a security policy says how to report a vulnerability',
    passed: /vulnerab/i.test(securityPolicy) && /(report|contact|email)/i.test(securityPolicy),
    detail: securityPolicy === '' ? 'SECURITY.md is missing' : 'SECURITY.md is present and names a reporting path',
  });

  const permissionProblems: string[] = [];
  for (const workflow of workflows) {
    const topLevel = /^permissions:/m.test(workflow.text);
    if (!topLevel) permissionProblems.push(`${workflow.path}: no top-level permissions`);
    if (/permissions:\s*write-all/.test(workflow.text)) permissionProblems.push(`${workflow.path}: write-all`);
  }
  checks.push({
    id: 'token-permissions',
    title: 'every workflow declares its token permissions',
    passed: workflows.length > 0 && permissionProblems.length === 0,
    detail: workflows.length === 0 ? 'no workflow files' : permissionProblems.length === 0 ? `${workflows.length} workflow(s), least privilege declared` : permissionProblems.join('; '),
  });

  const dangerous: string[] = [];
  const DANGEROUS_PATTERNS: Array<{ pattern: RegExp; why: string }> = [
    { pattern: /^\s*pull_request_target\s*:/m, why: 'pull_request_target runs with the base repository token' },
    { pattern: /\$\{\{\s*github\.event\.pull_request\.(?:title|body)\s*\}\}/, why: 'the pull request title or body is interpolated into a script' },
    { pattern: /\$\{\{\s*github\.event\.issue\.(?:title|body)\s*\}\}/, why: 'the issue title or body is interpolated into a script' },
    { pattern: /\$\{\{\s*github\.event\.comment\.body\s*\}\}/, why: 'a comment body is interpolated into a script' },
    { pattern: /\$\{\{\s*github\.event\.review\.body\s*\}\}/, why: 'a review body is interpolated into a script' },
    { pattern: /\$\{\{\s*github\.head_ref\s*\}\}/, why: 'the pull request branch name is interpolated into a script' },
    { pattern: /\$\{\{\s*github\.event\.workflow_run\.head_(?:branch|sha)\s*\}\}/, why: 'a workflow_run result is interpolated without a trust check' },
  ];
  for (const workflow of workflows) {
    for (const entry of DANGEROUS_PATTERNS) {
      if (entry.pattern.test(workflow.text)) dangerous.push(`${workflow.path}: ${entry.why}`);
    }
    for (const [index, line] of workflow.text.split('\n').entries()) {
      if (/^\s*if:/.test(line) && /\bsecrets\./.test(line)) dangerous.push(`${workflow.path}:${index + 1}: a secret is tested in an if expression`);
    }
  }
  checks.push({
    id: 'dangerous-workflow',
    title: 'no dangerous workflow patterns',
    passed: dangerous.length === 0,
    detail: dangerous.length === 0 ? `${workflows.length} workflow(s) clean` : dangerous.slice(0, 3).join('; '),
  });

  const updateTool = (await files.exists('.github/dependabot.yml')) || (await files.exists('.github/dependabot.yaml')) || (await files.exists('renovate.json')) || (await files.exists('.github/renovate.json'));
  checks.push({
    id: 'dependency-update-tool',
    title: 'a dependency update tool is configured',
    passed: updateTool,
    detail: updateTool ? 'a dependabot or renovate configuration is present' : 'no dependabot or renovate configuration',
  });

  const sbomCode = await files.exists('src/supplychain/sbom.ts');
  const packageScripts = (() => {
    try {
      const parsed = JSON.parse(packageJson ?? '{}') as { scripts?: Record<string, string> };
      return Object.values(parsed.scripts ?? {});
    } catch {
      return [];
    }
  })();
  const sbomScript = packageScripts.some((script) => script.includes('supplychain') && script.includes('sbom'));
  const sbomDocs = await files.exists('docs/supply-chain.md');
  checks.push({
    id: 'sbom',
    title: 'the project can emit its own SBOM',
    passed: sbomCode && sbomScript && sbomDocs,
    detail: `generator ${sbomCode ? 'yes' : 'no'}, package script ${sbomScript ? 'yes' : 'no'}, documented ${sbomDocs ? 'yes' : 'no'}`,
  });

  const ciTests = workflows.some((workflow) => /^\s{2,}pull_request\s*:/m.test(workflow.text) && /(pnpm test|vitest|cargo test)/.test(workflow.text));
  checks.push({
    id: 'ci-tests',
    title: 'CI runs the tests on a pull request',
    passed: ciTests,
    detail: ciTests ? 'a pull-request workflow runs the test suite' : 'no pull-request workflow runs the test suite',
  });

  const score = checks.filter((check) => check.passed).length;
  return { score, max: SCORECARD_MAX, threshold: SCORECARD_THRESHOLD, passed: score >= SCORECARD_THRESHOLD, checks };
}
