/**
 * The exploit feeds the risk model was built to read.
 *
 * `src/scoring/factors.ts` calls the exploitability bands *measured* and names
 * `kev`, `epss` and `exploit-feed` as their sources. Until this module existed
 * nothing in the product ever fetched any of them, so every scan fell through to
 * the assumed 0.5 and the factor table advertised a measurement the product did
 * not make. This is the producer, and its whole design follows from one rule:
 * a factor that says `measured` must be able to name the feed, the snapshot date
 * and the CVE it read.
 *
 * Two states have to stay different, because they produce different numbers:
 *
 * - the snapshot is present and the CVE is not in it — the feed answered *no*,
 *   which is a measurement;
 * - the snapshot is absent, unreadable or the wrong shape — nobody answered, and
 *   the factor is `unknown` with the reason attached, never `none`.
 *
 * Collapsing the second into the first is the false-clean class this repository
 * has already shipped three times in its adapters.
 */

export type FeedId = 'kev' | 'epss' | 'nvd';

/**
 * What this install knows about one feed right now.
 *
 * `absent` and `unreachable` mean the feed did not answer; `malformed` means it
 * answered with something unreadable. Only `current` and `stale` are usable: a
 * stale snapshot is a real measurement that has aged, and its age travels in the
 * evidence, so a reader can decide.
 */
export type FeedState = 'current' | 'stale' | 'malformed' | 'absent' | 'unreachable';

/** The bytes a feed answered with, and everything needed to audit them later. */
export interface FeedRead {
  feed: FeedId;
  /** The URL it came from, or the fixture path when the read was offline. */
  source: string;
  /** The date the feed itself states for its contents. Null when it does not say. */
  publishedAt: string | null;
  /** When this install read it, ISO-8601 UTC. */
  readAt: string;
  /** `sha256:` over the exact bytes stored, so a truncated file is detectable. */
  digest: string;
  /** Rows or records the parser accepted. */
  rows: number;
  /** Conditional-request headers the server answered with, for the next refresh. */
  etag: string | null;
  lastModified: string | null;
}

export interface FeedStatus {
  id: FeedId;
  state: FeedState;
  /** One sentence naming why the feed holds this state. */
  reason: string;
  read: FeedRead | null;
}

/** One CVE as CISA KEV lists it. */
export interface KevEntry {
  cve: string;
  dateAdded: string | null;
  dueDate: string | null;
  knownRansomware: boolean;
  vendorProject: string | null;
  product: string | null;
  name: string | null;
}

/** One CVE's FIRST EPSS score. */
export interface EpssEntry {
  cve: string;
  /** Probability of exploitation in the next 30 days, 0–1. */
  probability: number;
  percentile: number;
}

/** What NVD 2.0 says about one CVE that the risk model can use. */
export interface NvdEntry {
  cve: string;
  /** The highest CVSS base score across every metric NVD carries, and which one. */
  cvss: { version: string; score: number; vector: string | null; source: string } | null;
  publishedAt: string | null;
  lastModifiedAt: string | null;
}

/** The three parsed feeds plus what this install knows about each. */
export interface FeedCatalog {
  kev: ReadonlyMap<string, KevEntry>;
  epss: ReadonlyMap<string, EpssEntry>;
  nvd: ReadonlyMap<string, NvdEntry>;
  status: Record<FeedId, FeedStatus>;
  /** Where the snapshots were read from, so a reason names a path a person can check. */
  cacheDir: string;
}

/**
 * What the exploitability factor may conclude about one CVE.
 *
 * `none` is a measurement: the feeds were read and none of them lists the CVE.
 * `unknown` is the absence of a measurement, and `reason` says which feed was
 * missing or unreadable rather than leaving a reader to guess.
 */
export type ExploitationBand = 'kev' | 'epss' | 'none' | 'unknown';

export interface ExploitationSignal {
  cve: string;
  band: ExploitationBand;
  /** Source word for `Factor.source`: the feed that decided the band. */
  source: 'kev' | 'epss' | 'exploit-feed' | 'unknown';
  /** The sentence a risk factor carries as its evidence. */
  evidence: string;
  kev: KevEntry | null;
  epss: EpssEntry | null;
  nvd: NvdEntry | null;
  /** Whether a readable KEV snapshot took part in this answer. */
  kevCatalogRead: boolean;
  /** Whether a readable EPSS snapshot took part in this answer. */
  epssCatalogRead: boolean;
}

/** A feed file that is not the shape its producer promises. */
export class FeedFormatError extends Error {
  constructor(
    readonly feed: FeedId,
    reason: string
  ) {
    super(`${feed}: ${reason}`);
    this.name = 'FeedFormatError';
  }
}
