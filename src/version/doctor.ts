/**
 * Reporting version drift without changing any of the versions.
 *
 * Four places claim what this software is: `package.json`, the git tag a commit
 * carries, the docs a reader installs from, and the artifact a build produced.
 * They are edited at different times by different steps, so they drift. This
 * module reads all four and names every disagreement. It writes nothing: the
 * doctor diagnoses, and the release manager decides.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { readGitState, versionOfTag, type GitState } from './git.js';

export const VERSION_DOCTOR_SCHEMA = 'arniko.version-doctor/1';

export interface VersionClaim {
  path: string;
  line: number | null;
  version: string;
}

export interface ArtifactClaim {
  path: string;
  version: string | null;
  source: string;
}

export type DriftField = 'artifact' | 'docs' | 'tag';

export interface VersionDrift {
  field: DriftField;
  expected: string | null;
  actual: string | null;
  path: string | null;
  detail: string;
}

export interface VersionDoctorReport {
  schema: typeof VERSION_DOCTOR_SCHEMA;
  root: string;
  package: { path: string; name: string | null; version: string | null };
  git: GitState;
  docs: { claimed: string | null; sources: VersionClaim[]; consistent: boolean | null };
  artifact: { version: string | null; sources: ArtifactClaim[] };
  drift: VersionDrift[];
  warnings: string[];
  problems: string[];
  /** True only when every claim was read and every claim agrees. */
  consistent: boolean;
}

export interface VersionDoctorOptions {
  /** A git state already read by the caller, mostly for a test. */
  git?: GitState;
}

const SEMVER = String.raw`\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?`;

interface DocVersionSource {
  file: string;
  /** Every match's first capture group is the version. */
  patterns: RegExp[];
}

/**
 * The docs that make a version claim a user installs from.
 *
 * `CHANGELOG.md` and the release notes are deliberately absent: they are a
 * record of what was true on a date, and a historical version there is not drift.
 */
const DOC_VERSION_SOURCES: DocVersionSource[] = [
  { file: 'docs/distribution.md', patterns: [new RegExp(String.raw`dirgha-arniko-(${SEMVER})\.tgz`, 'g')] },
  { file: 'docs/docker.md', patterns: [new RegExp(String.raw`ghcr\.io/dirgha-ai/arniko:(${SEMVER})`, 'g')] },
  { file: 'INSTALL-OFFLINE.md', patterns: [new RegExp(String.raw`Installing Arniko v?(${SEMVER})`, 'g')] },
  { file: 'docs/ci.md', patterns: [new RegExp(String.raw`dirgha-arniko-(${SEMVER})\.tgz`, 'g')] },
];

interface ArtifactVersionSource {
  file: string;
  pattern: RegExp;
  source: string;
}

/**
 * Where a built artifact states its own version.
 *
 * The compiled server's `/health` payload is no longer an independent claim: it
 * calls `releaseVersion()`, which reads `package.json` at runtime, so it cannot
 * disagree with the manifest. Statically reading a literal from it would report
 * "unread" for a payload that is correct by construction. The entry point's doc
 * header and a `dist/package.json` written by a packer remain inspectable
 * claims. A missing version is reported as missing rather than filled in from
 * `package.json`.
 */
const ARTIFACT_VERSION_SOURCES: ArtifactVersionSource[] = [
  {
    file: 'dist/package.json',
    pattern: new RegExp(String.raw`"version"\s*:\s*"(${SEMVER})"`),
    source: 'packed manifest',
  },
  {
    file: 'dist/index.js',
    pattern: new RegExp(String.raw`@dirgha/arniko v(${SEMVER})`),
    source: 'compiled entry-point header',
  },
];

function displayPath(path: string, from: string = process.cwd()): string {
  const rel = relative(from, path);
  return (rel.startsWith('..') || rel === '' ? path : rel).split(sep).join('/');
}

function readText(path: string): string | null {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return null;
  }
}

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let cursor = 0; cursor < index && cursor < text.length; cursor++) {
    if (text.charCodeAt(cursor) === 10) line += 1;
  }
  return line;
}

function readPackage(root: string): { path: string; name: string | null; version: string | null; problem: string | null } {
  const path = join(root, 'package.json');
  const text = readText(path);
  if (text === null) return { path, name: null, version: null, problem: `no package.json at ${path}` };
  try {
    const parsed = JSON.parse(text) as { name?: unknown; version?: unknown };
    const name = typeof parsed.name === 'string' ? parsed.name : null;
    const version = typeof parsed.version === 'string' && parsed.version.trim() !== '' ? parsed.version : null;
    return {
      path,
      name,
      version,
      problem: version === null ? `${path} records no version` : null,
    };
  } catch (error) {
    return {
      path,
      name: null,
      version: null,
      problem: `${path} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

function readDocs(root: string): { claimed: string | null; sources: VersionClaim[] } {
  const claims: VersionClaim[] = [];
  for (const source of DOC_VERSION_SOURCES) {
    const path = join(root, source.file);
    const text = readText(path);
    if (text === null) continue;
    const seen = new Set<string>();
    for (const pattern of source.patterns) {
      pattern.lastIndex = 0;
      let match: RegExpExecArray | null = pattern.exec(text);
      while (match !== null) {
        const version = match[1];
        if (version !== undefined && !seen.has(version)) {
          seen.add(version);
          claims.push({ path: source.file, line: lineAt(text, match.index), version });
        }
        match = pattern.exec(text);
      }
    }
  }
  claims.sort((a, b) => a.path.localeCompare(b.path) || a.version.localeCompare(b.version));
  const versions = [...new Set(claims.map((claim) => claim.version))];
  return { claimed: versions.length === 1 ? versions[0] ?? null : null, sources: claims };
}

function readArtifacts(root: string): ArtifactClaim[] {
  const claims: ArtifactClaim[] = [];
  for (const source of ARTIFACT_VERSION_SOURCES) {
    const path = join(root, source.file);
    if (!existsSync(path)) continue;
    const text = readText(path);
    if (text === null) {
      claims.push({ path: source.file, version: null, source: source.source });
      continue;
    }
    const match = source.pattern.exec(text);
    claims.push({ path: source.file, version: match?.[1] ?? null, source: source.source });
  }
  return claims;
}

function claimsText(claims: VersionClaim[]): string {
  return claims.map((claim) => `${claim.version} (${claim.path}:${claim.line ?? '?'})`).join(', ');
}

/**
 * Read every version claim under `root`.
 *
 * The report is a value, not a side effect: a caller can serialise it, a test can
 * inspect it, and nothing here writes a file or moves a tag.
 */
export function inspectVersions(root: string, options: VersionDoctorOptions = {}): VersionDoctorReport {
  const absolute = resolve(root);
  const pkg = readPackage(absolute);
  const docs = readDocs(absolute);
  const artifacts = readArtifacts(absolute);
  const git = options.git ?? readGitState(absolute);

  const drift: VersionDrift[] = [];
  const warnings: string[] = [];
  const problems: string[] = [];
  if (pkg.problem) problems.push(pkg.problem);

  // The artifact claims its own version. A missing artifact is a problem rather
  // than a mismatch: "not built" and "built as a different version" are two
  // different things, and only one of them is drift.
  const artifactVersions = [...new Set(artifacts.map((claim) => claim.version).filter((value): value is string => value !== null))];
  const artifactVersion = artifactVersions.length === 1 ? artifactVersions[0] ?? null : null;
  if (artifacts.length === 0) {
    problems.push('no built artifact under dist/; run the build before trusting a version report');
  } else if (artifactVersions.length === 0) {
    problems.push(`no version could be read from ${artifacts.map((claim) => claim.path).join(', ')}`);
  } else if (artifactVersions.length > 1) {
    drift.push({
      field: 'artifact',
      expected: pkg.version,
      actual: null,
      path: null,
      detail: `the built artifacts disagree: ${claimsText(artifacts.map((claim) => ({ path: claim.path, line: null, version: claim.version ?? '(unread)' })))}`,
    });
  }
  const unread = artifacts.filter((claim) => claim.version === null).map((claim) => claim.path);
  if (unread.length > 0) {
    problems.push(`no version could be read from ${unread.join(', ')}`);
  }
  if (pkg.version !== null) {
    for (const claim of artifacts) {
      if (claim.version === null || claim.version === pkg.version) continue;
      drift.push({
        field: 'artifact',
        expected: pkg.version,
        actual: claim.version,
        path: claim.path,
        detail: `${claim.path} (${claim.source}) says ${claim.version}, package.json says ${pkg.version}`,
      });
    }
  }

  // The docs are several files that must agree with each other before they can
  // agree with the package. A disagreement between them is its own drift entry.
  if (docs.sources.length === 0) {
    problems.push('no install docs claim a version; the doctor cannot check what a reader is told');
  }
  if (docs.claimed === null && docs.sources.length > 0) {
    drift.push({
      field: 'docs',
      expected: pkg.version,
      actual: null,
      path: null,
      detail: `the install docs disagree: ${claimsText(docs.sources)}`,
    });
  }
  if (pkg.version !== null) {
    for (const claim of docs.sources) {
      if (claim.version === pkg.version) continue;
      drift.push({
        field: 'docs',
        expected: pkg.version,
        actual: claim.version,
        path: claim.path,
        detail: `${claim.path}:${claim.line ?? '?'} says ${claim.version}, package.json says ${pkg.version}`,
      });
    }
  }

  if (!git.available) {
    problems.push(git.reason ?? 'git state is unavailable');
  } else {
    if (git.nearestTag === null) {
      problems.push('no tag reaches HEAD; there is no release number to compare against');
    } else {
      const tagged = versionOfTag(git.nearestTag);
      if (tagged === null) {
        warnings.push(`the nearest tag "${git.nearestTag}" is not a semantic version`);
      } else if (pkg.version !== null && tagged !== pkg.version) {
        drift.push({
          field: 'tag',
          expected: pkg.version,
          actual: tagged,
          path: null,
          detail: `the nearest tag ${git.nearestTag} names ${tagged}, package.json says ${pkg.version}`,
        });
      }
      if (git.aheadOfTag !== null && git.aheadOfTag > 0) {
        warnings.push(
          `HEAD is ${git.aheadOfTag} commit(s) past ${git.nearestTag}; the version claims describe that tag, not this commit`,
        );
      }
    }
    if (git.dirty === true) {
      warnings.push('the working tree is dirty; a build from it cannot be reproduced from the commit alone');
    }
    if (git.tag !== null) {
      const exact = versionOfTag(git.tag);
      if (exact !== null && pkg.version !== null && exact !== pkg.version) {
        const already = drift.some((entry) => entry.field === 'tag' && entry.actual === exact);
        if (!already) {
          drift.push({
            field: 'tag',
            expected: pkg.version,
            actual: exact,
            path: null,
            detail: `HEAD carries ${git.tag}, whose version is ${exact}, package.json says ${pkg.version}`,
          });
        }
      }
    }
  }

  drift.sort((a, b) => a.field.localeCompare(b.field) || (a.path ?? '').localeCompare(b.path ?? '') || a.detail.localeCompare(b.detail));
  warnings.sort();
  problems.sort();

  return {
    schema: VERSION_DOCTOR_SCHEMA,
    root: displayPath(absolute),
    package: { path: pkg.path, name: pkg.name, version: pkg.version },
    git,
    docs: { claimed: docs.claimed, sources: docs.sources, consistent: docs.claimed !== null },
    artifact: { version: artifactVersion, sources: artifacts },
    drift,
    warnings,
    problems,
    consistent: problems.length === 0 && drift.length === 0,
  };
}

function artifactLine(report: VersionDoctorReport): string {
  if (report.artifact.sources.length === 0) return 'none — no built artifact under dist/';
  return report.artifact.sources
    .map((claim) => `${claim.version ?? 'unread'} (${claim.path}, ${claim.source})`)
    .join(', ');
}

/** A terminal report. No colour: a release log is often a redirected file. */
export function renderVersionDoctor(report: VersionDoctorReport): string {
  const lines: string[] = [];
  const git = report.git;
  lines.push(`arniko version-doctor — ${report.root}`);
  lines.push(`  package.json     ${report.package.version ?? 'unread'}`);
  lines.push(
    `  git commit       ${git.commit ?? 'unknown'}${git.branch ? ` (${git.branch})` : ''}${
      git.dirty === null ? '' : git.dirty ? ', dirty' : ', clean'
    }`,
  );
  lines.push(
    `  git tag          ${git.nearestTag ?? 'none'}${
      git.aheadOfTag === null ? '' : git.aheadOfTag > 0 ? ` (${git.aheadOfTag} commit(s) ahead)` : ' (at HEAD)'
    }`,
  );
  lines.push(`  docs claimed     ${report.docs.claimed ?? 'unread or disagreed'}`);
  lines.push(`  built artifact   ${artifactLine(report)}`);
  if (report.drift.length === 0) {
    lines.push('drift: none');
  } else {
    lines.push(`drift: ${report.drift.length}`);
    for (const entry of report.drift) lines.push(`  - ${entry.detail}`);
  }
  if (report.warnings.length > 0) {
    lines.push('warnings:');
    for (const warning of report.warnings) lines.push(`  - ${warning}`);
  }
  if (report.problems.length > 0) {
    lines.push('problems:');
    for (const problem of report.problems) lines.push(`  - ${problem}`);
  }
  lines.push(report.consistent ? 'consistent: yes' : 'consistent: no');
  return `${lines.join('\n')}\n`;
}
