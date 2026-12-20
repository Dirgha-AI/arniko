/**
 * Components in, licence classes and findings out.
 *
 * The analysis is read from the SBOM/SCA component data, never from a guess
 * about a package's name. For each component:
 *
 * - every declared licence string is parsed as an SPDX expression;
 * - the expressions are joined with `AND`, because a manifest that lists two
 *   licences has not said the consumer may choose (the SPDX way to say that is
 *   `OR`);
 * - the class is the best alternative of the joined expression: an `OR` is a
 *   choice, so a dual-licensed `MIT OR GPL-3.0-only` package is permissive, and
 *   `MIT AND GPL-3.0-only` is copyleft;
 * - an unparseable expression is `malformed`, not `unknown`: one says the data
 *   is broken, the other says the obligations are unread. Neither is permission.
 *
 * A finding is raised per issue, not per component, so a copyleft component with
 * a deprecated id appears in both counts. The component table keeps one row per
 * component with its original and normalized expressions, so a reader can always
 * get from a count back to the evidence.
 */

import type { Severity } from '../../contract/types.js';
import type { LicenseInput, LicenseScope } from './sbom-input.js';
import {
  bestAlternativeFamily,
  parseSpdxExpression,
  renderAlternative,
  type LicenseFamily,
  type LicenseTerm,
} from './spdx.js';

export const LICENSE_REPORT_SCHEMA = 'arniko.license-report/1';

export const LICENSE_FINDING_KINDS = ['copyleft', 'weak-copyleft', 'unknown', 'deprecated', 'malformed'] as const;
export type LicenseFindingKind = (typeof LICENSE_FINDING_KINDS)[number];

export const LICENSE_CLASSES = ['permissive', 'weak-copyleft', 'copyleft', 'unknown', 'malformed'] as const;
export type LicenseClass = (typeof LICENSE_CLASSES)[number];

export interface LicenseDeprecation {
  from: string;
  to: string;
}

export interface LicenseComponent {
  purl: string;
  name: string;
  version: string;
  ecosystem: string;
  source: string;
  scope: LicenseScope;
  /** The declared licence strings, exactly as the source wrote them. */
  original: string[];
  /** The canonical SPDX expression. `NOASSERTION` when the source states none. */
  normalized: string;
  class: LicenseClass;
  /** The family of the best alternative, before the malformed case. */
  family: LicenseFamily;
  /** Every way the expression can be satisfied, rendered as AND-sets. */
  alternatives: string[];
  /** Every distinct canonical term, including `WITH` exceptions. */
  terms: string[];
  /** Deprecated ids that were replaced, with the replacement. */
  deprecated: LicenseDeprecation[];
  /** One sentence per expression that could not be parsed. */
  errors: string[];
  /** For weak copyleft: what the boundary decision has to answer. */
  boundaryNote: string | null;
}

export interface LicenseFinding {
  /** `lic:<kind>:<purl>`, stable across runs. */
  id: string;
  kind: LicenseFindingKind;
  /** The unified finding model's category vocabulary for licence issues. */
  category: 'license_copyleft' | 'license_weak_copyleft' | 'license_unknown' | 'license_deprecated' | 'license_malformed';
  severity: Severity;
  /** `unknown` when the obligations could not be read at all. */
  state: 'present' | 'unknown';
  purl: string;
  component: string;
  version: string;
  scope: LicenseScope;
  class: LicenseClass;
  normalized: string;
  original: string[];
  message: string;
}

export interface LicenseClassCounts {
  permissive: number;
  'weak-copyleft': number;
  copyleft: number;
  unknown: number;
  malformed: number;
}

export interface LicenseReport {
  schema: typeof LICENSE_REPORT_SCHEMA;
  root: { name: string; version: string };
  components: LicenseComponent[];
  findings: LicenseFinding[];
  counts: {
    components: number;
    byClass: LicenseClassCounts;
    byScope: { runtime: LicenseClassCounts; dev: LicenseClassCounts };
    deprecated: number;
    withoutLicence: number;
    malformed: number;
    unresolved: number;
    unreadableSources: number;
  };
  unresolved: LicenseInput['unresolved'];
  unreadable: LicenseInput['unreadable'];
  warnings: string[];
}

function emptyClassCounts(): LicenseClassCounts {
  return { permissive: 0, 'weak-copyleft': 0, copyleft: 0, unknown: 0, malformed: 0 };
}

function classOf(family: LicenseFamily): LicenseClass {
  return family;
}

function boundaryNoteFor(terms: readonly LicenseTerm[]): string | null {
  const notes = new Set<string>();
  for (const term of terms) {
    if (term.family !== 'weak-copyleft') continue;
    if (term.id.startsWith('LGPL-')) {
      notes.add(
        'LGPL boundary: link dynamically or run it as a separate process, carry its licence and a written source offer, and publish the changes you make to it.',
      );
    } else if (term.id.startsWith('MPL-')) {
      notes.add('MPL boundary: keep it in its own files, carry its licence, and publish the source of the files you modify.');
    } else {
      notes.add(
        `${term.id} boundary: keep it in a separate module or process, carry its licence, and honour its source-offer terms for the files it covers.`,
      );
    }
  }
  return notes.size === 0 ? null : [...notes].join(' ');
}

function uniqueBy<T>(items: T[], key: (item: T) => string): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const item of items) {
    const id = key(item);
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(item);
  }
  return out;
}

function componentClass(original: string[]): {
  normalized: string;
  class: LicenseClass;
  family: LicenseFamily;
  alternatives: string[];
  terms: string[];
  deprecated: LicenseDeprecation[];
  errors: string[];
  boundaryNote: string | null;
} {
  if (original.length === 0) {
    return {
      normalized: 'NOASSERTION',
      class: 'unknown',
      family: 'unknown',
      alternatives: [],
      terms: [],
      deprecated: [],
      errors: [],
      boundaryNote: null,
    };
  }

  const parsed = original.map((expression) => parseSpdxExpression(expression));
  const errors = parsed.flatMap((expression) =>
    expression.errors.map((error) => `in "${expression.original}": ${error}`),
  );
  const deprecated = uniqueBy(
    parsed.flatMap((expression) =>
      expression.terms.filter((term) => term.deprecated).map((term) => ({ from: term.raw, to: term.id })),
    ),
    (entry) => `${entry.from}->${entry.to}`,
  );

  if (errors.length > 0) {
    const terms = uniqueBy(
      parsed.flatMap((expression) => expression.terms.map((term) => (term.exception ? `${term.id} WITH ${term.exception}` : term.id))),
      (term) => term,
    );
    return {
      normalized: parsed
        .filter((expression) => expression.valid)
        .map((expression) => expression.normalized)
        .join(' AND '),
      class: 'malformed',
      family: 'unknown',
      alternatives: [],
      terms,
      deprecated,
      errors,
      boundaryNote: null,
    };
  }

  const normalized = parsed.map((expression) => expression.normalized).join(' AND ');
  const whole = parseSpdxExpression(normalized);
  if (!whole.valid) {
    return {
      normalized,
      class: 'malformed',
      family: 'unknown',
      alternatives: [],
      terms: [],
      deprecated,
      errors: whole.errors.map((error) => `in the combined expression: ${error}`),
      boundaryNote: null,
    };
  }

  const family = bestAlternativeFamily(whole.alternatives);
  const allTerms = uniqueBy(
    whole.terms,
    (term) => `${term.id}${term.exception ? ` WITH ${term.exception}` : ''}`,
  );
  return {
    normalized,
    class: classOf(family),
    family,
    alternatives: whole.alternatives.map((alternative) => renderAlternative(alternative)),
    terms: allTerms.map((term) => (term.exception ? `${term.id} WITH ${term.exception}` : term.id)),
    deprecated,
    errors: [],
    boundaryNote: boundaryNoteFor(allTerms),
  };
}

function severityFor(kind: LicenseFindingKind, scope: LicenseScope): Severity {
  switch (kind) {
    case 'malformed':
      return 'high';
    case 'copyleft':
      return scope === 'runtime' ? 'high' : 'low';
    case 'weak-copyleft':
      return scope === 'runtime' ? 'medium' : 'info';
    case 'unknown':
      return scope === 'runtime' ? 'medium' : 'low';
    case 'deprecated':
      return 'low';
  }
}

function finding(
  component: LicenseComponent,
  kind: LicenseFindingKind,
  message: string,
): LicenseFinding {
  const category = `license_${kind.replace('-', '_')}` as LicenseFinding['category'];
  return {
    id: `lic:${kind}:${component.purl}`,
    kind,
    category,
    severity: severityFor(kind, component.scope),
    state: kind === 'malformed' || kind === 'unknown' ? 'unknown' : 'present',
    purl: component.purl,
    component: component.name,
    version: component.version,
    scope: component.scope,
    class: component.class,
    normalized: component.normalized,
    original: component.original,
    message,
  };
}

function findingsFor(component: LicenseComponent): LicenseFinding[] {
  const findings: LicenseFinding[] = [];
  const where = `${component.name}@${component.version} (${component.scope === 'dev' ? 'dev-only' : 'runtime'})`;

  switch (component.class) {
    case 'copyleft':
      findings.push(
        finding(
          component,
          'copyleft',
          `${where} is under ${component.normalized}, strong copyleft. ` +
            (component.scope === 'runtime'
              ? 'The distributed work inherits it: replace the component, isolate it behind a boundary a lawyer accepts, or record an approved exception.'
              : 'It does not ship, but it is in the build tree: keep it out of the distributed artefact.'),
        ),
      );
      break;
    case 'weak-copyleft':
      findings.push(
        finding(
          component,
          'weak-copyleft',
          `${where} is under ${component.normalized}, weak copyleft. ${component.boundaryNote ?? 'Keep it behind a documented boundary.'}`,
        ),
      );
      break;
    case 'unknown':
      findings.push(
        finding(
          component,
          'unknown',
          component.original.length === 0
            ? `${where} states no licence. An unstated licence is not permission: identify the terms before relying on it.`
            : `${where} declares ${component.normalized}, which this reader does not know. Its obligations are unread, not absent.`,
        ),
      );
      break;
    case 'permissive':
      break;
    case 'malformed':
      findings.push(
        finding(
          component,
          'malformed',
          `${where} declares a licence this reader cannot parse (${component.errors.join('; ')}). No permission can be read from it.`,
        ),
      );
      break;
  }

  if (component.deprecated.length > 0) {
    findings.push(
      finding(
        component,
        'deprecated',
        `${where} uses deprecated SPDX id(s): ${component.deprecated
          .map((entry) => `${entry.from} → ${entry.to}`)
          .join(', ')}. The report judges the replacement.`,
      ),
    );
  }

  return findings;
}

export function analyzeLicenses(input: LicenseInput): LicenseReport {
  const components: LicenseComponent[] = input.components.map((component) => {
    const analysed = componentClass(component.licences);
    return {
      purl: component.purl,
      name: component.name,
      version: component.version,
      ecosystem: component.ecosystem,
      source: component.source,
      scope: component.scope,
      original: component.licences,
      ...analysed,
    };
  });

  components.sort((a, b) => a.purl.localeCompare(b.purl));

  const byClass = emptyClassCounts();
  const runtime = emptyClassCounts();
  const dev = emptyClassCounts();
  for (const component of components) {
    byClass[component.class] += 1;
    if (component.scope === 'runtime') runtime[component.class] += 1;
    else dev[component.class] += 1;
  }

  return {
    schema: LICENSE_REPORT_SCHEMA,
    root: input.root,
    components,
    findings: components.flatMap(findingsFor),
    counts: {
      components: components.length,
      byClass,
      byScope: { runtime, dev },
      deprecated: components.filter((component) => component.deprecated.length > 0).length,
      withoutLicence: components.filter((component) => component.original.length === 0).length,
      malformed: components.filter((component) => component.class === 'malformed').length,
      unresolved: input.unresolved.length,
      unreadableSources: input.unreadable.length,
    },
    unresolved: input.unresolved,
    unreadable: input.unreadable,
    warnings: [...new Set(input.warnings)],
  };
}
