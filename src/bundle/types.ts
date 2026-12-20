/**
 * The vocabulary of an air-gapped enterprise bundle.
 *
 * A bundle is one archive that carries everything a scan needs with no network:
 * the rule packs, the credential pack, the feed snapshot, the advisory database,
 * an SBOM, and any other binary asset the operator packages. A manifest lists
 * every file with its size and SHA-256, and an Ed25519 detached signature over
 * that manifest is what makes the archive tamper-evident.
 *
 * The format is versioned by `BUNDLE_FORMAT`. A reader that meets a version it
 * does not know refuses the bundle instead of reading the fields it recognises:
 * a newer writer may have changed the meaning of a field, and a partial read
 * would report a verified bundle that was never verified under its own rules.
 */

/** The manifest format this build writes and reads. */
export const BUNDLE_FORMAT = 'arniko.bundle/1';

/** The manifest file at the archive root. */
export const MANIFEST_NAME = 'manifest.json';

/** The Ed25519 detached signature over the exact manifest bytes, base64. */
export const SIGNATURE_NAME = 'manifest.sig';

/**
 * The signer's public key, hex.
 *
 * It travels beside the signature so a reader can tell a corrupt signature from
 * an untrusted signer. It is never the trust decision: the operator pins the
 * keys they accept, and a key that arrives inside the bundle is only a claim.
 */
export const SIGNER_KEY_NAME = 'manifest.key';

/** What one bundled file is, so the install runbook can name what it carries. */
export const BUNDLE_FILE_KINDS = ['asset', 'rules', 'database', 'feeds', 'sbom', 'metadata'] as const;
export type BundleFileKind = (typeof BUNDLE_FILE_KINDS)[number];

/** One file in the manifest: where it lands, what it is, and the bytes it must have. */
export interface BundleFile {
  /** POSIX relative path inside the bundle. */
  path: string;
  kind: BundleFileKind;
  /** Bytes, as read when the bundle was built. */
  size: number;
  /** Lowercase hex SHA-256 of the file's bytes. */
  sha256: string;
  /**
   * Permission bits, 0 to 0o777.
   *
   * It is in the signed manifest so an executable scanner binary stays
   * executable and an archive header cannot change it: the installer applies
   * this value, not the one in the tar entry.
   */
  mode: number;
}

/**
 * Where each air-gap resource lives inside the bundle.
 *
 * A path here is also a manifest entry. The install path refuses a resource
 * that names nothing, which is the difference between an offline scan that
 * used the bundle's rules and one that quietly fell back to an empty set.
 */
export interface BundleResourcePaths {
  /** Rule directories or files, applied by the engines that read them. */
  rules: string[];
  /** Advisory database files, read by the offline dependency scan. */
  databases: string[];
  /** The credential pack the in-process secret scanner reads. */
  secretsPack: string | null;
  /** The exploit-feed cache directory, read by scoring with no network. */
  feeds: string | null;
  /** The SBOM that describes what the bundle carries. */
  sbom: string | null;
}

/** The signed document. `manifest.json` is its canonical JSON plus one newline. */
export interface BundleManifest {
  format: string;
  /** The Arniko version that built the bundle. */
  arnikoVersion: string;
  /**
   * The build moment, ISO-8601, or null.
   *
   * Null is the default so two builds of the same inputs are byte-identical.
   * An operator who wants a date passes one, and accepts that the archive is
   * then unique to that second.
   */
  createdAt: string | null;
  resources: BundleResourcePaths;
  /** Every bundled file, sorted by path. Excludes the manifest and signature files. */
  files: BundleFile[];
}

/** One problem with a bundle, named by a stable code and the path it concerns. */
export interface BundleIssue {
  code: BundleIssueCode;
  /** The bundle path the issue is about, when it is about one file. */
  path?: string;
  message: string;
}

export const BUNDLE_ISSUE_CODES = [
  'archive_unreadable',
  'archive_entry_unsafe',
  'manifest_missing',
  'manifest_invalid',
  'manifest_duplicate',
  'format_unsupported',
  'signature_missing',
  'signature_malformed',
  'signature_invalid',
  'signature_untrusted',
  'signer_key_missing',
  'file_missing',
  'file_hash_mismatch',
  'file_size_mismatch',
  'file_unlisted',
  'resource_missing',
] as const;

export type BundleIssueCode = (typeof BUNDLE_ISSUE_CODES)[number];

/** A bundle failure that carries every issue found, not only the first. */
export class BundleError extends Error {
  readonly issues: BundleIssue[];

  constructor(message: string, issues: BundleIssue[] = []) {
    super(message);
    this.name = 'BundleError';
    this.issues = issues;
  }
}

/** One line per issue, for a CLI or an install log. */
export function describeIssues(issues: readonly BundleIssue[]): string {
  return issues.map((issue) => (issue.path ? `${issue.code} ${issue.path}: ${issue.message}` : `${issue.code}: ${issue.message}`)).join('\n');
}
