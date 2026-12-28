/**
 * The credential pack's shapes.
 *
 * A rule is data and stays data: the detector reads these fields and nothing
 * else. The three that carry the design are `regex` (its first capture group is
 * the credential), `keywords` (a lowercase prefilter, so a rule costs nothing on
 * a file that never names its provider) and `components` (another rule's id plus
 * a line window, for credentials that only mean something as a pair).
 */

export type SecretConfidence = 'high' | 'medium' | 'low';

/** One rule from `rules/secrets/arniko-secrets.yml`. */
export interface SecretRule {
  id: string;
  provider: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidence: SecretConfidence;
  cwe: string[];
  keywords: string[];
  regex: string;
  /** Match across the whole file rather than line by line. */
  multiline?: boolean;
  /**
   * Which capture group holds the credential, when a pack says so explicitly.
   *
   * `0` means the whole match (the convention a Gitleaks-compatible TOML pack
   * uses by default); a positive number is that capture group. Absent keeps the
   * pack's original convention: group one when it exists, otherwise the match.
   */
  secretGroup?: number;
  /** A regular expression over the file's path, so a rule can be scoped. */
  path?: string;
  /** Minimum Shannon entropy of the credential, in bits per character. */
  entropy?: number;
  /** Another rule this credential pairs with, and the line window to pair in. */
  components?: Array<{ id: string; within: number }>;
  /** The provider probe in `validate.ts` that can tell a live key from a dead one. */
  validate?: string;
  /**
   * Why this format has no probe, for the rules that declare one and cannot be
   * asked. A rule declares exactly one of `validate` and `needsValidation`, so a
   * credentialed scan can say which of its findings nobody confirmed rather than
   * leaving them looking the same as a format nobody asked about.
   */
  needsValidation?: string;
}

/**
 * A credential format that is safe to publish, or that exists only in a sandbox.
 *
 * `keywords` narrows it in the same way a rule's do: when the entry names any,
 * the value is only discarded if the match context contains one of them. That is
 * how a 32-character hex string is recognised as a Bugsnag key and not as
 * somebody's access token.
 */
export interface DenylistEntry {
  id: string;
  provider: string;
  reason: string;
  regex: string;
  keywords?: string[];
}

export interface SecretPack {
  id: string;
  version: string;
  rules: SecretRule[];
  denylist: DenylistEntry[];
  /** Present when the pack asks the detector to unwrap encoded values. */
  decode?: DecodePolicy;
}

/** A rule that matched, before suppression and grouping. */
export interface SecretMatch {
  rule: SecretRule;
  file: string;
  line: number;
  column: number;
  /** The credential itself. Never leaves the process unredacted. */
  secret: string;
  /** The line the match sits on, for the denylist's context test. */
  context: string;
  /** The text the rule's expression matched, for a match-scoped allowlist. */
  matched?: string;
}

/**
 * What a provider probe learned.
 *
 * The vocabulary is deliberate. `unknown` is not `invalid`: a 429 or a 403 the
 * provider refuses to explain is a fact about the probe, not about the key, and
 * a scanner that reports it as dead would be inventing one.
 */
export type ValidationStatus = 'valid' | 'invalid' | 'revoked' | 'unknown' | 'error' | 'needs_validation';

export interface ValidationOutcome {
  status: ValidationStatus;
  /** Human-readable, and redacted. Never contains the credential. */
  reason: string;
  /** Non-secret facts the provider returned, such as an account id. */
  analysis?: Record<string, string>;
}

/** An encoding the detector unwraps before it matches. */
export type SecretEncoding = 'base64' | 'base64url' | 'hex' | 'url';

/**
 * One unwrap, outermost first.
 *
 * `steps[0]` names the encoding the file itself holds. Each later step names the
 * encoding found inside the previous step's output, so a value wrapped twice
 * reads as `base64` then `url` rather than as one made-up name.
 */
export interface DecodeStep {
  encoding: SecretEncoding;
  /** Length of the encoded form at this step, in characters. */
  length: number;
}

/**
 * What the pack says about decoding.
 *
 * A decoded payload has no provider name beside it, so the keyword prefilter
 * cannot narrow a rule inside one. `confidence` is therefore the gate: only
 * rules whose expression is specific enough to stand without a keyword are
 * tried through a decode. The list a rule lands on is its own confidence, so a
 * pack author changes what is decoded by changing what a rule claims, not by
 * editing a second list that can drift from the first.
 */
export interface DecodePolicy {
  /** Encodings the detector unwraps, in the order it tries them. */
  encodings: SecretEncoding[];
  /**
   * Unwraps per candidate. One reads a single wrap; two reads
   * `base64(base64(x))`, and the chain says which encoding it found at each step.
   */
  maxDepth: number;
  /** The confidence a rule must declare to be tried inside a decoded payload. */
  confidence: SecretConfidence;
}

/** A commit, as git reports it. */
export interface CommitRef {
  sha: string;
  author: string;
  /** Author date, ISO 8601, as git prints it. */
  date: string;
  /**
   * Author date in seconds since the epoch.
   *
   * Ordering uses this rather than `date`, because an ISO string carries the
   * author's timezone offset and comparing two of them as text puts a later
   * commit before an earlier one across timezones.
   */
  epoch: number;
  /** The commit's first line. */
  subject: string;
}

/**
 * How a value reached a history scan.
 *
 * A working-tree scan says where a value is. A history scan has to say when and
 * by whom, because the file the operator can open may no longer contain it: the
 * commit is the evidence that the credential was committed at all.
 */
export interface HistoryOrigin {
  /** The commits whose diff added or removed the blob, oldest first, at most 100. */
  commits: CommitRef[];
  /** How many commits touched the blob. */
  total: number;
  /**
   * Whether git could name them at all.
   *
   * A failed lookup leaves `commits` empty, and an empty list reports as zero
   * commits unless this says the question was never answered.
   */
  known: boolean;
  /** The commit that first introduced the blob, when git could name it. */
  introduced: CommitRef | null;
  /** The blob's object id, so a reader can fetch it at any time. */
  blob: string;
  /** Every path the blob was seen at, sorted. */
  paths: string[];
}
