/**
 * Release tags against the version they name.
 *
 * A tag is a claim about a commit: `v0.3.0` says the tree it points at is
 * version 0.3.0. Two kinds of skew break that claim. A tag can name a version
 * the package.json at its commit does not carry, and a tag can name a version
 * newer than the release line package.json declares. The v0.2.3 tag that sat
 * ahead of the 0.2.2 release line was the second kind.
 *
 * A tag whose commit is not an ancestor of the branch being checked is a
 * warning, not an error: the published v0.2.2 release was cut from the
 * 2026-12-04 release branch, and history that is already published stays
 * recorded rather than rewritten.
 */

import { makeReport, type CheckFinding, type CheckReport } from './types.js';

export interface TagObservation {
  /** The tag name, e.g. `v0.3.0`. */
  tag: string;
  /** The `version` in package.json at the tagged commit, or null when unreadable. */
  version: string | null;
  /** Whether the tagged commit is an ancestor of the branch being checked. */
  onMain?: boolean;
}

export interface TagDriftReport extends CheckReport {
  canonical: string | null;
  tags: TagObservation[];
}

/** The version a `vX.Y.Z` tag names, or null for a tag that names none. */
export function parseTagVersion(tag: string): string | null {
  const match = /^v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/.exec(tag);
  return match?.[1] ?? null;
}

/** Compare two semver strings by numeric core; a pre-release sorts before its release. */
export function compareVersions(a: string, b: string): number {
  const dashA = a.indexOf('-');
  const dashB = b.indexOf('-');
  const coreA = dashA === -1 ? a : a.slice(0, dashA);
  const preA = dashA === -1 ? undefined : a.slice(dashA + 1);
  const coreB = dashB === -1 ? b : b.slice(0, dashB);
  const preB = dashB === -1 ? undefined : b.slice(dashB + 1);
  const partsA = coreA.split('.').map((part) => Number.parseInt(part, 10));
  const partsB = coreB.split('.').map((part) => Number.parseInt(part, 10));
  for (let index = 0; index < 3; index += 1) {
    const left = partsA[index] ?? 0;
    const right = partsB[index] ?? 0;
    if (left !== right) return left < right ? -1 : 1;
  }
  if (preA === preB) return 0;
  if (preA === undefined) return 1;
  if (preB === undefined) return -1;
  const idsA = preA.split('.');
  const idsB = preB.split('.');
  for (let index = 0; index < Math.max(idsA.length, idsB.length); index += 1) {
    const left = idsA[index];
    const right = idsB[index];
    if (left === undefined) return -1;
    if (right === undefined) return 1;
    if (/^\d+$/.test(left) && /^\d+$/.test(right)) {
      const delta = Number(left) - Number(right);
      if (delta !== 0) return delta < 0 ? -1 : 1;
    } else if (left !== right) {
      return left < right ? -1 : 1;
    }
  }
  return 0;
}

export function detectTagDrift(options: { canonical: string | null; tags: TagObservation[] }): TagDriftReport {
  const findings: CheckFinding[] = [];
  if (options.tags.length === 0) {
    findings.push({
      rule: 'tags/no-tags',
      severity: 'warning',
      message: 'no release tags were found, so the tag check had nothing to compare (a shallow clone?)',
      file: '.git',
    });
  }
  for (const observation of options.tags) {
    const named = parseTagVersion(observation.tag);
    if (named === null) {
      findings.push({
        rule: 'tags/unparsed-tag',
        severity: 'warning',
        message: `tag ${observation.tag} does not name a vX.Y.Z version`,
        file: '.git',
      });
      continue;
    }
    if (observation.version === null) {
      findings.push({
        rule: 'tags/unreadable-version',
        severity: 'error',
        message: `tag ${observation.tag} points at a commit with no readable package.json version`,
        file: 'package.json',
      });
      continue;
    }
    if (observation.version !== named) {
      findings.push({
        rule: 'tags/version-mismatch',
        severity: 'error',
        message: `tag ${observation.tag} names ${named} but package.json at that commit says ${observation.version}`,
        file: 'package.json',
      });
    }
    if (options.canonical !== null && compareVersions(named, options.canonical) > 0) {
      findings.push({
        rule: 'tags/ahead-of-package',
        severity: 'error',
        message: `tag ${observation.tag} names ${named}, newer than package.json ${options.canonical}`,
        file: 'package.json',
      });
    }
    if (observation.onMain === false) {
      findings.push({
        rule: 'tags/not-on-main',
        severity: 'warning',
        message: `tag ${observation.tag} points at a commit that is not an ancestor of the checked branch`,
        file: '.git',
      });
    }
  }
  return { ...makeReport(findings), canonical: options.canonical, tags: options.tags };
}
