/**
 * The compatibility contract behind third-party checks.
 *
 * A customer writes a check once and expects it to keep working. That promise is
 * only worth making if the software can tell when it is broken, so version
 * negotiation is explicit in both directions:
 *
 * - A **check document** states its format version (`arniko.check/1`). A version
 *   this build does not implement is refused with the version named. An unknown
 *   document is never ignored, because an ignored check reads as a check that
 *   ran and found nothing.
 * - A **plugin** states the SDK range it was written against (`sdk: "^1.0.0"`).
 *   A plugin whose range excludes this SDK is refused at load, not run.
 *
 * What is stable in a minor release: every field of the declarative document,
 * the plugin entry point, the context methods, and the outcome vocabulary. What
 * may change in a minor release: new optional fields, new operators, new context
 * methods. Removal or a change of meaning is a major bump.
 */

/** The SDK version this build implements. */
export const EXTENSION_SDK_VERSION = '1.0.0';

/** The declarative document version this build writes and reads. */
export const CHECK_DOCUMENT_VERSION = 'arniko.check/1';

/** Every document version this build accepts. A version outside this list is refused. */
export const CHECK_DOCUMENT_VERSIONS = [CHECK_DOCUMENT_VERSION] as const;

/** The rule collection document version this build writes and reads. */
export const RULES_DOCUMENT_VERSION = 'arniko.rules/1';

/** Every rule collection version this build accepts. A version outside this list is refused. */
export const RULES_DOCUMENT_VERSIONS = [RULES_DOCUMENT_VERSION] as const;

/** The range of SDK versions a new plugin should declare. */
export const PLUGIN_SDK_RANGE = '^1.0.0';

/** Public surface that a minor release will not break. */
export const STABLE_API = [
  'document.version',
  'document.id',
  'document.name',
  'document.severity',
  'document.confidence',
  'document.description',
  'document.remediation',
  'document.cwe',
  'document.owasp',
  'document.references',
  'document.targets',
  'document.match',
  'document.examples',
  'rules.document.version',
  'rules.document.rules',
  'rules.rule.id',
  'rules.rule.message',
  'rules.rule.severity',
  'rules.rule.languages',
  'rules.rule.match',
  'plugin.defineCheck',
  'plugin.run',
  'plugin.sdk',
  'context.files.read',
  'context.files.exists',
  'context.files.glob',
  'context.report',
  'context.log',
  'outcome.status',
  'outcome.findings',
  'outcome.examined',
] as const;

/** Present, but may change shape in a minor release. Never required in a check. */
export const EXPERIMENTAL_API = ['document.metadata', 'outcome.skipped'] as const;

/** Fields kept readable for two minor releases after being deprecated. */
export const DEPRECATIONS: ReadonlyArray<{ field: string; since: string; removedIn: string | null; replacement: string | null }> = [];

export interface SdkStatement {
  sdk: string;
  documentVersion: string;
  documentVersions: readonly string[];
  rulesDocumentVersion: string;
  rulesDocumentVersions: readonly string[];
  recommendedPluginRange: string;
  stable: readonly string[];
  experimental: readonly string[];
  deprecations: typeof DEPRECATIONS;
}

/** The machine-readable statement `arniko check sdk` prints. */
export function compatibilityStatement(): SdkStatement {
  return {
    sdk: EXTENSION_SDK_VERSION,
    documentVersion: CHECK_DOCUMENT_VERSION,
    documentVersions: CHECK_DOCUMENT_VERSIONS,
    rulesDocumentVersion: RULES_DOCUMENT_VERSION,
    rulesDocumentVersions: RULES_DOCUMENT_VERSIONS,
    recommendedPluginRange: PLUGIN_SDK_RANGE,
    stable: STABLE_API,
    experimental: EXPERIMENTAL_API,
    deprecations: DEPRECATIONS,
  };
}

interface ParsedVersion {
  major: number;
  minor: number;
  patch: number;
  /** How many parts the author wrote: 1 for `1`, 2 for `1.2`, 3 for `1.2.3`. */
  parts: 1 | 2 | 3;
}

const VERSION_PATTERN = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?$/;
const TOKEN_PATTERN = /^(\^|~|>=|<=|>|<|=)?(.+)$/;
const WILDCARD = /^(\d+)(?:\.(\d+))?\.(?:x|X|\*)$/;

/**
 * Reads `1`, `1.2` or `1.2.3`. A missing part is zero, which is what `^1` means
 * to everyone who writes it.
 */
function parseVersion(value: string): ParsedVersion {
  const match = VERSION_PATTERN.exec(value.trim());
  if (!match) {
    throw new Error(`'${value}' is not a version of the form major.minor.patch`);
  }
  const parts = (match[3] !== undefined ? 3 : match[2] !== undefined ? 2 : 1) as 1 | 2 | 3;
  return {
    major: Number(match[1]),
    minor: Number(match[2] ?? 0),
    patch: Number(match[3] ?? 0),
    parts,
  };
}

function compare(a: ParsedVersion, b: ParsedVersion): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}

/** Whether two versions sit on the same major line, or the same minor line when the target names one. */
function sameLine(version: ParsedVersion, target: ParsedVersion): boolean {
  if (version.major !== target.major) return false;
  return target.parts < 2 || version.minor === target.minor;
}

function satisfiesToken(token: string, version: ParsedVersion): boolean {
  if (token === '*') return true;
  // `^1.x` is the same statement as `^1`, and both mean the major line.
  if (token.endsWith('.x') || token.endsWith('.X') || token.endsWith('.*')) {
    const withoutMinorWildcard = token.slice(0, -2);
    if (/^[\^~]?\d+$/.test(withoutMinorWildcard)) token = withoutMinorWildcard;
  }
  // `1.x` and `1.2.x` name a major or minor line, which is the caret's promise
  // spelled another way.
  const wildcard = WILDCARD.exec(token);
  if (wildcard) {
    if (Number(wildcard[1]) !== version.major) return false;
    return wildcard[2] === undefined || Number(wildcard[2]) === version.minor;
  }
  const match = TOKEN_PATTERN.exec(token);
  if (!match) throw new Error(`'${token}' is not a version constraint`);
  const operator = match[1] ?? '';
  const target = parseVersion(match[2] ?? '');
  const relation = compare(version, target);

  switch (operator) {
    case '':
    case '=':
      // A partial version is a line, not a build: `1` means 1.x, `1.2` means
      // 1.2.x, and only `1.2.3` means itself.
      if (target.parts < 3) return sameLine(version, target);
      return relation === 0;
    case '>':
      return relation > 0;
    case '>=':
      return relation >= 0;
    case '<':
      return relation < 0;
    case '<=':
      return relation <= 0;
    case '~':
      // ~1.2.3 allows patch releases: >=1.2.3 <1.3.0. A partial target names
      // less: ~1 is the major line and ~1.2 is the minor line.
      if (relation < 0) return false;
      if (target.parts < 3) return sameLine(version, target);
      return version.major === target.major && version.minor === target.minor;
    case '^': {
      if (relation < 0) return false;
      // ^1.2.3 allows <2.0.0; ^0.2.3 allows <0.3.0; ^0.0.3 allows only 0.0.3.
      if (target.major > 0) return version.major === target.major;
      if (target.minor > 0) return version.major === 0 && version.minor === target.minor;
      return relation === 0;
    }
    default:
      throw new Error(`'${operator}' is not a version operator`);
  }
}

/**
 * Whether `version` falls inside `range`.
 *
 * A bare or partial version names a line, as npm reads it: `1` is `1.x`, `1.2`
 * is `1.2.x`. Only a full `major.minor.patch` is exact, because an author who
 * writes `1` means the major line and an author who writes `1.2.3` means that
 * build.
 *
 * A range is one or more constraints separated by spaces, all of which must
 * hold: `>=1.0.0 <2.0.0`. A malformed range throws rather than answering, since
 * answering "false" for a range nobody can read would turn an authoring typo
 * into a plugin that silently never runs.
 */
export function satisfies(range: string, version: string = EXTENSION_SDK_VERSION): boolean {
  const target = parseVersion(version);
  const tokens = range.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) throw new Error('the SDK range is empty');
  return tokens.every((token) => satisfiesToken(token, target));
}

/** Whether this build can read a document of the given version. */
export function documentVersionSupported(version: string): boolean {
  return (CHECK_DOCUMENT_VERSIONS as readonly string[]).includes(version);
}

/** Whether this build can read a rule collection of the given version. */
export function ruleDocumentVersionSupported(version: string): boolean {
  return (RULES_DOCUMENT_VERSIONS as readonly string[]).includes(version);
}
