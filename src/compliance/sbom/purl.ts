/**
 * Package URLs, per the purl spec.
 *
 * Each ecosystem has its own normalisation rule and getting it wrong makes two
 * SBOMs of the same tree disagree, so the rules are stated here once:
 *
 * - PyPI names are lowercased and `_` becomes `-` (PEP 503), because
 *   `Django_Rest_Framework` and `django-rest-framework` are one project.
 * - npm scoped names keep their case and encode the `@` as `%40`.
 * - Maven is `group/artifact`, both as written.
 * - Go module paths are used as written, including the `v` on the version.
 * - Composer names keep their vendor/package form.
 * - NuGet keeps its case (the feed is case-insensitive, the id is not rewritten).
 */

import type { Ecosystem } from './types.js';

/** PEP 503: lowercase, and runs of `_`, `-` and `.` collapse to a single `-`. */
export function normalisePyPi(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, '-');
}

function encode(segment: string): string {
  return encodeURIComponent(segment).replace(/%2F/gi, '/');
}

export function purlFor(ecosystem: Ecosystem | 'generic', name: string, version: string, namespace?: string): string {
  switch (ecosystem) {
    case 'npm': {
      const encoded = name.startsWith('@') ? `%40${name.slice(1)}` : name;
      return `pkg:npm/${encoded}@${encode(version)}`;
    }
    case 'pypi':
      return `pkg:pypi/${normalisePyPi(name)}@${encode(version)}`;
    case 'golang':
      // Go's purl keeps the module path's slashes and the version's `v`.
      return `pkg:golang/${name}@${encode(version)}`;
    case 'maven':
      return `pkg:maven/${namespace ?? ''}/${name}@${encode(version)}`;
    case 'cargo':
      return `pkg:cargo/${name}@${encode(version)}`;
    case 'gem':
      return `pkg:gem/${name}@${encode(version)}`;
    case 'composer':
      return `pkg:composer/${name}@${encode(version)}`;
    case 'nuget':
      return `pkg:nuget/${name}@${encode(version)}`;
    default:
      return `pkg:generic/${encode(name)}@${encode(version)}`;
  }
}

/**
 * A stable identifier for SPDX, which allows only `[a-zA-Z0-9.-]` after the
 * `SPDXRef-` prefix. Everything else becomes `-`, and a hash suffix keeps two
 * different purls from collapsing onto one id.
 */
export function spdxIdFor(purl: string, taken: Set<string>): string {
  const cleaned = purl.replace(/^pkg:/, '').replace(/[^a-zA-Z0-9.-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  const base = `SPDXRef-Package-${cleaned || 'unnamed'}`;
  if (!taken.has(base)) {
    taken.add(base);
    return base;
  }
  let index = 2;
  while (taken.has(`${base}-${index}`)) index += 1;
  const unique = `${base}-${index}`;
  taken.add(unique);
  return unique;
}
