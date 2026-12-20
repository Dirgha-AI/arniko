/**
 * Pinning: workflow actions to commit SHAs, dependencies to a lockfile.
 *
 * A tag is a name its owner can move. `uses: owner/action@v4` runs whatever
 * `v4` points at today, so a compromised or retargeted tag becomes code in this
 * repository's CI with this repository's token. A commit SHA cannot be moved,
 * and the trailing comment keeps the readable version beside it.
 *
 * The dependency half is smaller: a range is fine when a lockfile pins the
 * resolution, and a wildcard, `latest`, or an unpinned git URL is not. Docker
 * base tags are reported as warnings because a digest pin is a separate
 * decision from a dependency pin.
 */

import { makeReport, type CheckFinding, type CheckReport } from './types.js';

export interface WorkflowFile {
  path: string;
  text: string;
}

export interface ActionRef {
  file: string;
  line: number;
  /** `owner/repo` or `owner/repo/subdir`, or the whole `docker://` value. */
  repository: string;
  /** Everything after `@`; empty when the reference has none. */
  ref: string;
  raw: string;
}

export const COMMIT_SHA = /^[0-9a-f]{40}$/;

/** Every `uses:` in a workflow, comments and local actions excluded. */
export function scanActionRefs(path: string, text: string): ActionRef[] {
  const refs: ActionRef[] = [];
  for (const [index, line] of text.split('\n').entries()) {
    const match = /^\s*(?:-\s*)?uses:\s*['"]?([^'"\s#]+)['"]?/.exec(line);
    if (!match?.[1]) continue;
    const value = match[1];
    if (value.startsWith('./') || value.startsWith('../')) continue;
    if (value.startsWith('docker://')) {
      refs.push({ file: path, line: index + 1, repository: value, ref: value, raw: value });
      continue;
    }
    const at = value.lastIndexOf('@');
    if (at <= 0) {
      refs.push({ file: path, line: index + 1, repository: value, ref: '', raw: value });
      continue;
    }
    refs.push({ file: path, line: index + 1, repository: value.slice(0, at), ref: value.slice(at + 1), raw: value });
  }
  return refs;
}

export function checkWorkflowPins(files: WorkflowFile[]): CheckReport {
  const findings: CheckFinding[] = [];
  for (const file of files) {
    for (const ref of scanActionRefs(file.path, file.text)) {
      if (ref.repository.startsWith('docker://')) {
        if (!/@sha256:[0-9a-f]{64}$/.test(ref.repository)) {
          findings.push({
            rule: 'pins/docker-tag',
            severity: 'error',
            message: `${ref.repository} is a tag; pin the image digest (@sha256:...)`,
            file: file.path,
            line: ref.line,
          });
        }
        continue;
      }
      if (!COMMIT_SHA.test(ref.ref)) {
        findings.push({
          rule: 'pins/action-tag-ref',
          severity: 'error',
          message: `${ref.repository} is pinned to ${ref.ref || 'no ref'}; pin a 40-character commit SHA and keep the version in a comment`,
          file: file.path,
          line: ref.line,
        });
      }
    }
  }
  return makeReport(findings);
}

export interface ManifestPinsInput {
  packageJson?: string | null;
  cargoToml?: string | null;
  /** Lockfile names present at the root, e.g. `pnpm-lock.yaml`, `Cargo.lock`. */
  lockfiles?: string[];
  dockerfiles?: Array<{ path: string; text: string }>;
}

interface Dependency {
  name: string;
  spec: string;
  section: string;
}

function npmDependencies(packageJson: string): Dependency[] {
  const parsed = JSON.parse(packageJson) as Record<string, unknown>;
  const out: Dependency[] = [];
  for (const section of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const block = parsed[section];
    if (!block || typeof block !== 'object') continue;
    for (const [name, spec] of Object.entries(block as Record<string, unknown>)) {
      out.push({ name, spec: String(spec), section });
    }
  }
  return out;
}

const MUTABLE_SPEC = /^(?:latest|\*|x|X|)$/;
const GIT_SPEC = /^(?:git\+|github:|gitlab:|bitbucket:|https?:\/\/.*\.git)/;

export function checkManifestPins(input: ManifestPinsInput): CheckReport {
  const findings: CheckFinding[] = [];
  const lockfiles = input.lockfiles ?? [];
  const hasNpmLock = lockfiles.some((name) => name === 'pnpm-lock.yaml' || name === 'package-lock.json' || name === 'yarn.lock');
  const hasCargoLock = lockfiles.includes('Cargo.lock');

  if (input.packageJson) {
    let dependencies: Dependency[];
    try {
      dependencies = npmDependencies(input.packageJson);
    } catch (error) {
      findings.push({ rule: 'pins/package-json-invalid', severity: 'error', message: `package.json is not JSON: ${error instanceof Error ? error.message : String(error)}`, file: 'package.json' });
      dependencies = [];
    }
    for (const dependency of dependencies) {
      if (MUTABLE_SPEC.test(dependency.spec)) {
        findings.push({
          rule: 'pins/dependency-mutable',
          severity: 'error',
          message: `${dependency.name} is "${dependency.spec}" in ${dependency.section}; name a version`,
          file: 'package.json',
        });
      } else if (GIT_SPEC.test(dependency.spec)) {
        findings.push({
          rule: 'pins/dependency-git-url',
          severity: 'error',
          message: `${dependency.name} is fetched from ${dependency.spec}; a git spec needs a commit`,
          file: 'package.json',
        });
      } else if (!hasNpmLock && !dependency.spec.startsWith('workspace:')) {
        findings.push({
          rule: 'pins/no-npm-lockfile',
          severity: 'error',
          message: `${dependency.name} is a range (${dependency.spec}) and no pnpm-lock.yaml, package-lock.json or yarn.lock pins it`,
          file: 'package.json',
        });
      }
    }
    if (dependencies.length > 0 && !hasNpmLock) {
      findings.push({ rule: 'pins/no-npm-lockfile', severity: 'error', message: 'package.json has dependencies but no npm lockfile is present', file: 'package.json' });
    }
  }

  if (input.cargoToml) {
    const lines = input.cargoToml.split('\n');
    for (const [index, line] of lines.entries()) {
      const wildcard = /^\s*([A-Za-z0-9_-]+)\s*=\s*"\*"\s*$/.exec(line);
      if (wildcard?.[1]) {
        findings.push({ rule: 'pins/cargo-wildcard', severity: 'error', message: `${wildcard[1]} is "*"; name a version`, file: 'Cargo.toml', line: index + 1 });
      }
      if (!/\bgit\s*=/.test(line)) continue;
      const rev = /\brev\s*=\s*"([^"]+)"/.exec(line)?.[1];
      const branch = /\bbranch\s*=/.exec(line);
      if (!rev) {
        findings.push({
          rule: 'pins/cargo-git-unpinned',
          severity: 'error',
          message: `${line.trim()} fetches a git dependency without rev; pin a 40-character commit`,
          file: 'Cargo.toml',
          line: index + 1,
        });
      } else if (!COMMIT_SHA.test(rev)) {
        findings.push({ rule: 'pins/cargo-git-rev', severity: 'error', message: `rev "${rev}" is not a 40-character commit SHA`, file: 'Cargo.toml', line: index + 1 });
      } else if (branch) {
        findings.push({ rule: 'pins/cargo-git-branch', severity: 'warning', message: 'a branch is named beside a pinned rev; the rev wins, remove the branch to avoid doubt', file: 'Cargo.toml', line: index + 1 });
      }
    }
    if (/\[dependencies\]|\[workspace\.dependencies\]/.test(input.cargoToml) && !hasCargoLock) {
      findings.push({ rule: 'pins/no-cargo-lockfile', severity: 'error', message: 'Cargo.toml declares dependencies but Cargo.lock is not present', file: 'Cargo.toml' });
    }
  }

  for (const dockerfile of input.dockerfiles ?? []) {
    for (const [index, line] of dockerfile.text.split('\n').entries()) {
      const match = /^\s*FROM\s+([^\s]+)(?:\s+AS\s+\S+)?\s*$/i.exec(line);
      if (!match?.[1] || match[1] === 'scratch') continue;
      if (!/@sha256:[0-9a-f]{64}$/.test(match[1])) {
        findings.push({
          rule: 'pins/docker-tag',
          severity: 'warning',
          message: `FROM ${match[1]} names a tag, not a digest`,
          file: dockerfile.path,
          line: index + 1,
        });
      }
    }
  }

  return makeReport(findings);
}
