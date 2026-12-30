/**
 * Version drift: one version, declared in many places, compared.
 *
 * `package.json` is the canonical version. Every other declaration that a user
 * reads or a release artifact carries must say the same thing: the health
 * endpoint, the SARIF driver, the action's default input, the install docs, the
 * Homebrew formula and the changelog. A release that bumps one of them and not
 * the others ships a scanner that reports a version it is not.
 *
 * Two sources are special. The changelog is read by its dated headings rather
 * than by position, because older release sections can sit above newer ones.
 * The Rust workspace version is recorded as an independent line: it names the
 * crates, not the npm package, and a difference is information rather than
 * drift. The cargo line is never allowed to excuse a difference among the
 * version a user sees.
 */

import { makeReport, type CheckFinding, type CheckReport } from './types.js';
import type { RepoFiles } from './files.js';

export type VersionSourceKind = 'match' | 'independent' | 'changelog';

export interface VersionSourceSpec {
  id: string;
  file: string;
  kind: VersionSourceKind;
  /** One capture group holding the version. Not used by `changelog`. */
  pattern?: RegExp;
  /** A file that may legitimately be absent, such as a release-only SBOM. */
  optional?: boolean;
  note?: string;
}

const SEMVER = String.raw`\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?`;

export const ARNIKO_VERSION_SOURCES: VersionSourceSpec[] = [
  { id: 'health-endpoint', file: 'src/app.ts', kind: 'match', pattern: new RegExp(String.raw`service: 'arniko',\s*\n\s*version: '(${SEMVER})'`) },
  { id: 'sarif-driver', file: 'src/api/routes.ts', kind: 'match', pattern: new RegExp(String.raw`name: 'Arniko',\s*\n\s*version: '(${SEMVER})'`) },
  { id: 'action-default', file: 'action.yml', kind: 'match', pattern: new RegExp(String.raw`^\s{2}version:\s*\n(?:.*\n){0,6}?\s{4}default: "(${SEMVER})"`, 'm') },
  { id: 'action-installer', file: 'src/ci/github-action.ts', kind: 'match', pattern: new RegExp(String.raw`RELEASE_VERSION = '(${SEMVER})'`) },
  { id: 'homebrew-formula', file: 'packaging/homebrew/arniko.rb', kind: 'match', pattern: new RegExp(String.raw`releases/download/v(${SEMVER})/`) },
  { id: 'distribution-docs', file: 'docs/distribution.md', kind: 'match', pattern: new RegExp(String.raw`dirgha-arniko-(${SEMVER})\.tgz`) },
  { id: 'ci-docs', file: 'docs/ci.md', kind: 'match', pattern: new RegExp(String.raw`dirgha-arniko-(${SEMVER})\.tgz`) },
  { id: 'website-docs', file: 'website/docs/index.md', kind: 'match', pattern: new RegExp(String.raw`at (${SEMVER})\.`) },
  { id: 'changelog', file: 'CHANGELOG.md', kind: 'changelog' },
  { id: 'rust-workspace', file: 'Cargo.toml', kind: 'independent', pattern: /^version = "([^"]+)"/m, note: 'the Rust crates version on their own line' },
];

export interface VersionObservation {
  id: string;
  file: string;
  kind: VersionSourceKind;
  version: string | null;
  note?: string;
}

export interface DriftReport extends CheckReport {
  canonical: string | null;
  observations: VersionObservation[];
}

export async function readPackageVersion(files: RepoFiles): Promise<string | null> {
  const text = await files.read('package.json');
  if (text === null) return null;
  try {
    const value = (JSON.parse(text) as { version?: unknown }).version;
    return typeof value === 'string' ? value : null;
  } catch {
    return null;
  }
}

/**
 * The version of the most recently dated release heading.
 *
 * `## [0.2.1] — 2026-11-28` above `## [0.3.0] — 2026-11-24` is a real history:
 * the public patch line was cut after the pilot. The date decides, not the order
 * and not the highest number; two releases dated the same day keep the first
 * (newest-first) heading.
 */
export function latestChangelogVersion(text: string): string | null {
  let best: { version: string; date: string } | null = null;
  for (const match of text.matchAll(/^## \[(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\][^\n]*?(\d{4}-\d{2}-\d{2})/gm)) {
    const [, version, date] = match;
    if (!version || !date) continue;
    if (!best || date > best.date) best = { version, date };
  }
  return best?.version ?? null;
}

export interface DriftOptions {
  files: RepoFiles;
  sources?: VersionSourceSpec[];
  /** A generated CycloneDX file to compare against, when one exists. */
  sbomPath?: string;
}

export async function detectVersionDrift(options: DriftOptions): Promise<DriftReport> {
  const sources = options.sources ?? ARNIKO_VERSION_SOURCES;
  const findings: CheckFinding[] = [];
  const observations: VersionObservation[] = [];

  const canonical = await readPackageVersion(options.files);
  if (canonical === null) {
    findings.push({ rule: 'drift/no-canonical-version', severity: 'error', message: 'package.json is missing or has no string version', file: 'package.json' });
  }

  for (const source of sources) {
    const text = await options.files.read(source.file);
    if (text === null) {
      observations.push({ id: source.id, file: source.file, kind: source.kind, version: null, note: source.note });
      if (!source.optional) {
        findings.push({ rule: 'drift/missing-source', severity: 'error', message: `${source.file} declares a version but is missing`, file: source.file });
      }
      continue;
    }
    let version: string | null = null;
    if (source.kind === 'changelog') version = latestChangelogVersion(text);
    else if (source.pattern) version = source.pattern.exec(text)?.[1] ?? null;
    observations.push({ id: source.id, file: source.file, kind: source.kind, version, note: source.note });

    if (version === null) {
      findings.push({ rule: 'drift/unreadable-source', severity: 'error', message: `${source.file} exists but no version could be read from it`, file: source.file });
      continue;
    }
    if (canonical === null) continue;
    if (source.kind === 'independent') {
      findings.push({
        rule: 'drift/independent-version',
        severity: 'info',
        message: `${source.file} declares ${version}; ${source.note ?? 'this line is versioned independently'} (canonical is ${canonical})`,
        file: source.file,
      });
      continue;
    }
    if (version !== canonical) {
      findings.push({
        rule: 'drift/version-mismatch',
        severity: 'error',
        message: `${source.file} declares ${version}, but package.json declares ${canonical}`,
        file: source.file,
      });
    }
  }

  if (options.sbomPath) {
    const text = await options.files.read(options.sbomPath);
    if (text === null) {
      findings.push({ rule: 'drift/sbom-missing', severity: 'warning', message: `${options.sbomPath} was named but is missing`, file: options.sbomPath });
    } else {
      let version: string | null = null;
      try {
        const document = JSON.parse(text) as { metadata?: { component?: { version?: unknown } } };
        version = typeof document.metadata?.component?.version === 'string' ? document.metadata.component.version : null;
      } catch {
        version = null;
      }
      observations.push({ id: 'sbom-root', file: options.sbomPath, kind: 'match', version });
      if (version === null) {
        findings.push({ rule: 'drift/sbom-unreadable', severity: 'error', message: `${options.sbomPath} has no metadata.component.version`, file: options.sbomPath });
      } else if (canonical !== null && version !== canonical) {
        findings.push({ rule: 'drift/version-mismatch', severity: 'error', message: `${options.sbomPath} declares ${version}, but package.json declares ${canonical}`, file: options.sbomPath });
      }
    }
  }

  return { ...makeReport(findings), canonical, observations };
}
