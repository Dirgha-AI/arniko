/**
 * Finding fingerprints and stable ids.
 *
 * A finding's identity is what it is about, not how a tool phrased it. Each
 * class has its own recipe:
 *
 * - **secret** — the rule and the place, with a digest of the value. The value
 *   itself never enters a key: it is hashed and discarded, so two keys can be
 *   compared and a key can be logged.
 * - **vulnerability** — the package, its version and the advisory id.
 * - **sast** — the rule, the place and a digest of the evidence.
 * - **iac** — the check, the resource and the place.
 * - **sbom** — the component and the issue the SBOM row is about.
 * - **other** — the rule, the place and a digest of the title.
 *
 * The exact-duplicate key is a digest over those parts. The correlation key is
 * coarser on purpose: the same secret in two files, or one CVE reported for one
 * package by two scanners, correlates without being merged into a single row.
 * Messages, titles and scanner order are not part of either key, which is what
 * makes an id survive a rerun and a reordered report.
 */

import { createHash } from 'node:crypto';
import type { Fingerprint, FindingClass, TriageFinding } from './types.js';

export interface FingerprintOptions {
  /** The scan root. An absolute path under it is made relative before hashing. */
  root?: string;
}

const SECRET_TOOLS = new Set(['arniko-secrets', 'betterleaks', 'gitleaks', 'trufflehog', 'detect-secrets']);
const VULNERABILITY_TOOLS = new Set([
  'trivy',
  'grype',
  'dependencies',
  'osv-scanner',
  'owasp-dependency-check',
  'pip-audit',
  'cargo-audit',
  'npm-audit',
  'snyk',
  'socket',
]);
const SAST_TOOLS = new Set(['opengrep', 'semgrep', 'bandit', 'gosec', 'detekt', 'codeql', 'bearer', 'eslint-security', 'spotbugs']);
const IAC_TOOLS = new Set(['checkov', 'arniko-iac', 'kics', 'tfsec']);
const SBOM_TOOLS = new Set(['syft', 'cdxgen', 'sbom']);

const SECRET_CATEGORIES = /secret|credential|token|key/i;
const VULNERABILITY_CATEGORIES = /vulnerab|dependency|package|cve/i;
const IAC_CATEGORIES = /iac|misconfig|infrastructure|terraform|kubernetes/i;
const SBOM_CATEGORIES = /sbom|license|component|supply-chain/i;

/** The class of issue a finding is, from its tool, category and metadata. */
export function classifyFinding(finding: TriageFinding): FindingClass {
  const tool = String(finding.tool ?? '').toLowerCase();
  const category = String(finding.category ?? '').toLowerCase();
  const metadata = finding.metadata ?? {};

  // The strongest signals first: a value that says what it is, then the
  // category the adapter chose, then the tool's own nature, then the metadata.
  if (metadata['secretHash'] !== undefined || metadata['secretType'] !== undefined) return 'secret';
  if (category && SECRET_CATEGORIES.test(category)) return 'secret';
  if (category && IAC_CATEGORIES.test(category)) return 'iac';
  if (category && SBOM_CATEGORIES.test(category)) return 'sbom';
  if (category && VULNERABILITY_CATEGORIES.test(category)) return 'vulnerability';
  if (SECRET_TOOLS.has(tool)) return 'secret';
  if (IAC_TOOLS.has(tool)) return 'iac';
  if (SBOM_TOOLS.has(tool)) return 'sbom';
  if (VULNERABILITY_TOOLS.has(tool)) return 'vulnerability';
  if (SAST_TOOLS.has(tool)) return 'sast';
  if (metadata['cve'] !== undefined || metadata['purl'] !== undefined || metadata['pkgName'] !== undefined) {
    return 'vulnerability';
  }
  return 'other';
}

/**
 * A path, in one form: POSIX separators, no `./`, no doubled slash, and
 * relative to the scan root when the root is known.
 *
 * This is what makes an id independent of where the tree was checked out: the
 * same file under `/home/a/repo` and `/tmp/b/repo` is `src/app.ts` both times.
 */
export function normalisePath(file: string, root?: string): string {
  let path = file.trim().replace(/\\/g, '/');
  if (root) {
    const normalisedRoot = root.trim().replace(/\\/g, '/').replace(/\/+$/, '');
    if (normalisedRoot && (path === normalisedRoot || path.startsWith(`${normalisedRoot}/`))) {
      path = path.slice(normalisedRoot.length).replace(/^\/+/, '');
    }
  }
  path = path.replace(/^(\.\/)+/, '').replace(/\/{2,}/g, '/').replace(/\/\.\//g, '/').replace(/\/\.$/, '');
  return path;
}

/** A rule id in one form: trimmed, with CVE and CWE identifiers in upper case. */
export function normaliseRule(rule: string): string {
  const value = rule.trim();
  if (/^cve[-_ ]?\d{4}[-_ ]?\d+$/i.test(value)) return value.toUpperCase().replace(/[_\s]/g, '-');
  if (/^cwe[-_ ]?\d+$/i.test(value)) return value.toUpperCase().replace(/[_\s]/g, '-');
  if (/^ghsa[-_ ]?[a-z0-9]{4}[-_ ]?[a-z0-9]{4}[-_ ]?[a-z0-9]{4}$/i.test(value)) return value.toUpperCase();
  return value;
}

/** The rule a finding is identified by, falling back to its title. */
function ruleOf(finding: TriageFinding): string {
  const named = finding.ruleId ?? finding.rule;
  if (named && String(named).trim()) return normaliseRule(String(named));
  if (finding.cwe && String(finding.cwe).trim()) return normaliseRule(String(finding.cwe));
  return normaliseRule(String(finding.title ?? 'unnamed')).toLowerCase();
}

/** `file:line:column`, or empty for a finding that names no file. */
function locationOf(finding: TriageFinding, options: FingerprintOptions): string {
  if (!finding.file || !String(finding.file).trim()) return '';
  const file = normalisePath(String(finding.file), options.root);
  const line = typeof finding.line === 'number' ? finding.line : 0;
  const column = typeof finding.column === 'number' ? finding.column : 0;
  return `${file}:${line}:${column}`;
}

/** A digest over length-prefixed parts, so no two different tuples collide by concatenation. */
function digest(...parts: string[]): string {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(`${part.length}:${part}\u0000`, 'utf8');
  return hash.digest('hex');
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

/** Whitespace in a snippet is formatting; the same code indented is the same code. */
function normaliseSnippet(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

interface PackageIdentity {
  name: string;
  version: string;
}

/** The component a finding is about, from its own metadata, never guessed from prose. */
function packageOf(finding: TriageFinding): PackageIdentity | null {
  const metadata = finding.metadata ?? {};
  const purl = text(metadata['purl']) || text(metadata['packageUrl']);
  if (purl) {
    // pkg:type/namespace/name@version
    const match = /^pkg:([^/]+)\/(.+?)(?:@([^?#]+))?$/i.exec(purl.trim());
    if (match) {
      const ecosystem = (match[1] ?? '').toLowerCase();
      const name = (match[2] ?? '').toLowerCase();
      return { name: `${ecosystem}/${name}`, version: match[3] ?? '' };
    }
  }
  const name =
    text(metadata['pkgName']) ||
    text(metadata['packageName']) ||
    text(metadata['package']) ||
    text(metadata['component']);
  if (!name) return null;
  const version = text(metadata['pkgVersion']) || text(metadata['version']) || '';
  return { name: name.trim().toLowerCase().replace(/^pkg:[^/]+\//, ''), version: version.trim() };
}

/** The advisory a finding is about: CVE, GHSA or the tool's own vulnerability id. */
function advisoryOf(finding: TriageFinding): string {
  const metadata = finding.metadata ?? {};
  const direct =
    text(metadata['cve']) ||
    text(metadata['cveId']) ||
    text(metadata['vulnerabilityId']) ||
    text(metadata['advisory']) ||
    text(metadata['ghsaId']);
  if (direct) return direct.trim().toUpperCase();

  const aliases = metadata['aliases'];
  if (Array.isArray(aliases)) {
    for (const alias of aliases) {
      if (typeof alias === 'string' && alias.trim()) return alias.trim().toUpperCase();
    }
  }

  const named = `${finding.ruleId ?? ''} ${finding.rule ?? ''} ${finding.title ?? ''}`;
  const cve = /\bCVE-\d{4}-\d{4,}\b/i.exec(named);
  if (cve) return cve[0].toUpperCase();
  const ghsa = /\bGHSA(?:-[a-z0-9]{4}){3}\b/i.exec(named);
  if (ghsa) return ghsa[0].toUpperCase();
  return '';
}

/**
 * A digest of the secret, never the secret.
 *
 * An adapter that already hashed the value supplies the hash. One that holds
 * the value in memory has it hashed here with a domain separator, and the value
 * is not stored. One that carries only redacted text has the redaction hashed:
 * the same redaction for the same secret is what makes correlation possible
 * without ever reading the credential.
 */
export function secretDigest(finding: TriageFinding): string {
  const metadata = finding.metadata ?? {};
  const suppliedHash = text(metadata['secretHash']);
  if (suppliedHash) return digest('secret-hash', suppliedHash.trim().toLowerCase());
  const raw = text(metadata['secret']) || text(metadata['rawSecret']) || text(metadata['match']);
  if (raw) return digest('secret-value', raw);
  const redacted = normaliseSnippet(text(finding.evidence) || text(finding.message) || text(finding.description));
  if (redacted) return digest('secret-evidence', redacted);
  return digest('secret-rule', ruleOf(finding));
}

/** One finding's identity. */
export function fingerprintFinding(finding: TriageFinding, options: FingerprintOptions = {}): Fingerprint {
  const findingClass = classifyFinding(finding);
  const rule = ruleOf(finding);
  const location = locationOf(finding, options);

  let contentHash: string;
  let correlationKey: string;

  switch (findingClass) {
    case 'secret': {
      const secret = secretDigest(finding);
      contentHash = digest('secret', secret);
      // The same credential in two files is one leak with two addresses.
      correlationKey = `secret:${secret}`;
      break;
    }
    case 'vulnerability': {
      const pkg = packageOf(finding);
      const advisory = advisoryOf(finding);
      contentHash = digest('vulnerability', pkg?.name ?? '', pkg?.version ?? '', advisory);
      correlationKey = `vulnerability:${pkg?.name ?? ''}:${advisory}`;
      break;
    }
    case 'sast': {
      const snippet = normaliseSnippet(text(finding.evidence) || text(finding.description) || text(finding.message));
      contentHash = digest('sast', snippet || rule);
      const weakness = finding.cwe && String(finding.cwe).trim() ? normaliseRule(String(finding.cwe)) : rule;
      correlationKey = `sast:${weakness}:${location}`;
      break;
    }
    case 'iac': {
      const metadata = finding.metadata ?? {};
      const resource = text(metadata['resource']) || text(metadata['resourceAddress']) || text(metadata['address']);
      contentHash = digest('iac', resource || location, rule);
      correlationKey = `iac:${resource || location}`;
      break;
    }
    case 'sbom': {
      const pkg = packageOf(finding);
      const issue = advisoryOf(finding) || normaliseRule(text(finding.metadata?.['license']) || rule);
      contentHash = digest('sbom', pkg?.name ?? '', pkg?.version ?? '', issue);
      correlationKey = `sbom:${pkg?.name ?? ''}:${issue}`;
      break;
    }
    case 'other': {
      const snippet = normaliseSnippet(text(finding.evidence) || text(finding.description) || text(finding.message));
      contentHash = digest('other', snippet || String(finding.title ?? ''));
      correlationKey = `other:${rule}:${location}`;
      break;
    }
  }

  const key = digest(findingClass, rule, location, contentHash);
  return { findingClass, rule, location, contentHash, key, correlationKey };
}

/** `fnd_` plus 16 hex characters: the id of one finding, before duplicate disambiguation. */
export function stableFindingId(finding: TriageFinding, options: FingerprintOptions = {}, occurrence = 1): string {
  const base = fingerprintFinding(finding, options).key;
  if (occurrence <= 1) return `fnd_${base.slice(0, 16)}`;
  return `fnd_${digest('occurrence', base, String(occurrence)).slice(0, 16)}`;
}

/** What tells two findings that share an identity apart, without using their order. */
function tiebreakDigest(finding: TriageFinding): string {
  return digest(
    'tiebreak',
    normaliseSnippet(text(finding.message)),
    normaliseSnippet(text(finding.description)),
    normaliseSnippet(text(finding.evidence)),
    String(finding.cwe ?? ''),
    String(finding.severity ?? ''),
  );
}

/**
 * Ids for a list of findings, aligned with the input.
 *
 * Findings that share an identity are disambiguated by a digest of their
 * differing content, not by their position: permuting the input permutes the
 * same multiset of ids. Truly identical findings are interchangeable and get
 * the same multiset either way.
 */
export function assignStableIds(findings: TriageFinding[], options: FingerprintOptions = {}): string[] {
  const entries = findings.map((finding, index) => ({
    index,
    finding,
    base: fingerprintFinding(finding, options).key,
    tiebreak: tiebreakDigest(finding),
  }));
  const groups = new Map<string, typeof entries>();
  for (const entry of entries) {
    const group = groups.get(entry.base);
    if (group) group.push(entry);
    else groups.set(entry.base, [entry]);
  }

  const ids = new Array<string>(findings.length);
  for (const group of groups.values()) {
    group.sort((a, b) => (a.tiebreak < b.tiebreak ? -1 : a.tiebreak > b.tiebreak ? 1 : a.index - b.index));
    for (const [position, entry] of group.entries()) {
      ids[entry.index] = stableFindingId(entry.finding, options, position + 1);
    }
  }
  return ids;
}
