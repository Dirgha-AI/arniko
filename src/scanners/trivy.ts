import { spawn } from 'child_process';
import { randomUUID } from 'crypto';
import { readFileSync } from 'fs';
import { homedir } from 'os';
import { join } from 'path';
import { failedResult, reportedPath } from './contract.js';
import { runTool } from './execution.js';
import { scannerEnv } from './env.js';
import { SIGNALS } from './signals.js';
import { probeTool, probeUnavailable } from './availability.js';
import type {
  ScanFinding,
  ScanResult,
  ScanSeverity,
  ScanTarget,
  TrivyConfig,
  TrivyFinding,
} from '../types/index.js';

/**
 * One row of trivy's `Results`. Trivy writes PascalCase keys; the lower-case
 * reads below are the older shape some 0.x builds emitted, so both are optional.
 */
interface TrivyResult {
  /** The artefact inside the image this row is about: `alpine:3.19 (alpine 3.19.9)`. */
  Target?: string;
  /** `os-pkgs`, `lang-pkgs`, `config`, `secret`. */
  Class?: string;
  Vulnerabilities?: unknown[];
  Misconfigurations?: unknown[];
  Secrets?: unknown[];
  vulnerabilities?: unknown[];
  misconfigurations?: unknown[];
  secrets?: unknown[];
}

/**
 * The image half of trivy's report metadata. Every field is optional because a
 * `trivy fs` run writes none of them, and because the adapter reads a file on
 * disk or another image source that may describe less.
 */
interface TrivyMetadata {
  OS?: { Family?: string; Name?: string; EOSL?: boolean };
  RepoTags?: string[];
  RepoDigests?: string[];
  ImageID?: string;
  Architecture?: string;
  ImageConfig?: { architecture?: string; os?: string };
  Layers?: Array<{ Digest?: string; DiffID?: string; Size?: number }>;
}

interface TrivyDocument {
  SchemaVersion?: number;
  ArtifactName?: string;
  ArtifactType?: string;
  Metadata?: TrivyMetadata;
  /** Absent — not empty — when trivy has nothing to report at all. */
  Results?: TrivyResult[];
}

/**
 * Trivy's own record of the vulnerability database it used.
 *
 * Written beside the database itself (`<cache>/db/metadata.json`), so it is the
 * answer to "which advisories was this result matched against" that does not
 * depend on reading trivy's stderr. `NextUpdate` is when trivy itself considers
 * the database stale.
 */
interface TrivyDatabaseMetadata {
  Version?: number;
  NextUpdate?: string;
  UpdatedAt?: string;
  DownloadedAt?: string;
}

/**
 * What one container scan covered, and what it could not.
 *
 * A container answer is only as complete as the layers trivy could read: an
 * image with no operating system has no OS package database to match, and a
 * scan whose advisory database has expired matched against advisories that may
 * have been superseded. Both are facts the report has to carry, because the
 * alternative is a reader taking "no findings" for "nothing vulnerable".
 */
interface ContainerAccounting {
  reference: string | null;
  digest: string | null;
  architecture: string | null;
  os: { family: string; name: string; eosl: boolean } | null;
  /** What trivy's report listed, not what it read: trivy scans the merged root filesystem. */
  layers: { reported: number; digests: string[] } | null;
  /**
   * `os` and `language` count trivy's result rows. `matched` is the package
   * count trivy logged while matching — the only evidence of how much it
   * actually looked at, since a result row is written whether it matched
   * fifteen packages or none. Null when trivy said nothing about it.
   *
   * `state` is what a reader needs and a finding count cannot give:
   * `complete` means packages were matched, `not_applicable` means this axis
   * does not exist for the image (no OS, no package database, or no feed for
   * the distribution version) and the reason says which, and `unknown` means
   * trivy said nothing this adapter could read.
   */
  packages: {
    os: number;
    language: number;
    matched: number | null;
    state: 'complete' | 'not_applicable' | 'unknown';
    reason?: string;
  };
  database: {
    state: 'fresh' | 'stale' | 'unknown';
    /** The directory trivy was told to use, so a reader can find the database described. */
    path: string;
    version: number | null;
    updatedAt: string | null;
    nextUpdate: string | null;
    ageDays: number | null;
    reason?: string;
  };
  /** What trivy did not examine, in the words a reader needs to know it. */
  notInspected: string[];
}

/**
 * Where a finding inside an image is, when the answer is a package.
 *
 * Trivy names the artefact it read in `Results[].Target`, which for a
 * filesystem scan is a path and for an image is a label — `alpine:3.19 (alpine
 * 3.19.9)` — so every OS-package finding of one image came back at the same
 * location and a reader could not tell them apart. The thing that differs
 * between those findings is the package, so that is the location: the image
 * itself is the scan's target, recorded once with the digest it resolved to.
 */
function attributeToPackages(findings: ScanFinding[]): ScanFinding[] {
  return findings.map((finding) => {
    const name = finding.metadata?.['pkgName'];
    if (typeof name !== 'string' || name.length === 0) return finding;
    const version = finding.metadata?.['pkgVersion'];
    const file = typeof version === 'string' && version.length > 0 ? `${name}@${version}` : name;
    return { ...finding, location: { ...finding.location, file } };
  });
}

/**
 * How many packages trivy logged as matched, summed across its result rows.
 *
 * trivy writes `[alpine] Detecting vulnerabilities... pkg_num=15` per row, and
 * `pkg_num=0` for a distribution whose package database it could not read. Null
 * when it logged no such line — which is not the same as zero, and is why the
 * caller treats both as insufficient evidence to call a run clean.
 */
function packagesMatched(stderr: string): number | null {
  const counts = [...stderr.matchAll(/pkg_num=(\d+)/g)].map((match) => Number(match[1]));
  if (counts.length === 0) return null;
  return counts.reduce((total, count) => total + count, 0);
}

/**
 * The digest an image reference resolved to, when trivy reported one.
 *
 * Only `RepoDigests`, the qualified `repo@digest` trivy resolved. `ImageID` is
 * not used as a fallback: for an image pulled from a registry it is the image's
 * own id rather than the manifest digest, and reporting it as the identity of
 * the reference would give a reader a string that `docker pull repo@digest`
 * rejects. For a locally built image trivy's `RepoDigests` entry *is* that id
 * (`local/app@sha256:…` equal to the image id) — which identifies the image
 * content, and is not something a registry serves. No digest is reported as
 * none.
 */
function imageDigestOf(metadata: TrivyMetadata): string | null {
  const qualified = (metadata.RepoDigests ?? []).find(
    (entry) => typeof entry === 'string' && entry.includes('@'),
  );
  return qualified ? qualified.slice(qualified.indexOf('@') + 1) : null;
}

/**
 * Trivy security scanner adapter for container images and filesystems.
 * Wraps the Aqua Security Trivy CLI to perform vulnerability scanning.
 * 
 * Production-ready implementation with:
 * - Robust error handling and timeout management
 * - Proper output parsing with validation
 * - Standardized severity mapping
 * - Support for filesystem, container images, and git repositories
 */
export class TrivyScanner {
  private config: TrivyConfig;
  private readonly DEFAULT_TIMEOUT = 300000; // 5 minutes
  // A repository scan should check dependencies, leaked secrets and IaC
  // misconfigurations; with only 'vuln' a Dockerfile or Terraform file is never
  // examined.
  private readonly DEFAULT_SCANNERS = ['vuln', 'secret', 'misconfig'];
  // Trivy's own default for `trivy image`, and the set that keeps an image scan
  // offline: see `scannersFor`.
  private readonly DEFAULT_IMAGE_SCANNERS = ['vuln', 'secret'];
  private readonly DEFAULT_SEVERITY = ['critical', 'high', 'medium'];

  constructor(config: TrivyConfig = {}) {
    // `scanners` is left unset here on purpose: the default set depends on what
    // is being scanned, and a value filled in now would be indistinguishable
    // from an explicit one.
    this.config = {
      severity: this.DEFAULT_SEVERITY,
      ...config
    };
  }

  private get binary(): string {
    return this.config.binary ?? 'trivy';
  }

  private get timeout(): number {
    return this.config.timeoutMs ?? this.DEFAULT_TIMEOUT;
  }

  /**
   * Executes a security scan against the provided target.
   * 
   * @param {ScanTarget} target - The target to scan (image, filesystem, or git repo)
   * @returns {Promise<ScanResult>} Promise resolving to standardized scan results
   */
  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    const scanId = randomUUID();

    try {
      // Trivy scans images and filesystems; the orchestrator sends `codebase`
      // for a repository scan, which maps to `trivy fs`.
      if (!['container', 'codebase', 'repository', 'repo', 'config', 'infrastructure'].includes(target.type)) {
        throw new Error(`Unsupported target type: ${target.type}. Trivy supports: container, codebase, config`);
      }

      const probe = await probeTool('trivy', this.binary, ['version'], 10_000);
      const unavailable = probeUnavailable(
        'trivy',
        target,
        startedAt,
        probe,
        this.binary,
        ['version'],
        'install from https://aquasecurity.github.io/trivy/'
      );
      if (unavailable) return unavailable;

      const run = await runTool(
        {
          tool: 'trivy',
          bin: this.binary,
          args: this.scanArguments(target),
          signals: SIGNALS['trivy'],
          timeoutMs: this.timeout,
          env: scannerEnv([
            'TRIVY_CACHE_DIR',
            'TRIVY_SKIP_DB_UPDATE',
            'TRIVY_DB_REPOSITORY',
            'TRIVY_USERNAME',
            'TRIVY_PASSWORD',
            'TRIVY_INSECURE',
            'TRIVY_TEMP_DIR',
            'TRIVY_JAVA_DB_REPOSITORY',
            'TRIVY_TIMEOUT',
            'TRIVY_QUIET',
          ]),
        },
        // Only an image scan may read trivy's `Results`-less document as zero
        // results. For a filesystem scan the same document stays what it was
        // before container scanning existed — a report trivy did not write — so
        // this change reaches no target it was not asked about.
        (text) => this.readDocument(text, target.type === 'container')
      );
      // Trivy found nothing, or it broke; the wrapper decided which, and this
      // adapter no longer owns that judgement.
      if (run.outcome === 'failed') {
        return failedResult('trivy', target, startedAt, run.reason, [], run.failureKind);
      }
      const trivyFindings = this.parseResult(run.report, this.scanRoot(target));
      const standardizedFindings =
        target.type === 'container'
          ? attributeToPackages(this.standardizeFindings(trivyFindings))
          : this.standardizeFindings(trivyFindings);
      const accounting =
        target.type === 'container'
          ? this.accountForContainer(run.report, standardizedFindings, run.stderr)
          : null;
      const completedAt = new Date();
      const durationMs = completedAt.getTime() - startedAt.getTime();

      // An image with no package axis is not a failed scan. trivy looked at
      // what it could — the filesystem, the secrets in it, any dependency file
      // — and this adapter reports that axis as `not_applicable` with the
      // reason, so the run carries what was examined and one axis a reader must
      // not rely on. Failing the whole scan instead would throw away the
      // analysis that did happen.
      //
      // The two cases below are different: there the packages may have been
      // matched and the answer is still not usable, which is what makes them
      // refusals rather than a stated gap.
      if (
        accounting &&
        accounting.packages.state === 'unknown' &&
        standardizedFindings.length === 0
      ) {
        return failedResult(
          'trivy',
          target,
          startedAt,
          `trivy ran on ${target.identifier} and this adapter could not establish whether any package was matched: ${accounting.packages.reason}`,
          [],
          'internal'
        );
      }
      if (
        accounting &&
        accounting.database.state !== 'fresh' &&
        standardizedFindings.length === 0
      ) {
        // An expired database, or one whose age could not be established, cannot
        // support "nothing vulnerable": the missing finding may have been
        // published after the database was built. `unknown` is held to the same
        // rule as `stale`, because it is the less informative of the two.
        return failedResult(
          'trivy',
          target,
          startedAt,
          `trivy found nothing in ${target.identifier}, but the vulnerability database it used is not current (${accounting.database.reason ?? 'its state is unknown'}); absence of findings against it is not evidence of absence`,
          [],
          'internal'
        );
      }

      return {
        scanId,
        status: 'completed',
        tool: 'trivy',
        target,
        findings: standardizedFindings,
        startedAt,
        completedAt,
        durationMs,
        metadata: {
          rawFindingCount: trivyFindings.length,
          scanners: this.scannersFor(target),
          severityFilter: this.config.severity,
          ...(accounting ? { image: accounting } : {}),
        }
      };
    } catch (error) {
      const completedAt = new Date();
      const errorMessage = error instanceof Error ? error.message : String(error);
      
      return {
        scanId,
        status: 'failed',
        tool: 'trivy',
        target,
        findings: [],
        startedAt,
        completedAt,
        durationMs: completedAt.getTime() - startedAt.getTime(),
        error: errorMessage,
      };
    }
  }

  /**
   * Verifies that the Trivy CLI is installed and accessible.
   * 
   * @returns {Promise<boolean>} True if Trivy is installed
   */
  async checkInstalled(): Promise<boolean> {
    return (await probeTool('trivy', this.binary, ['version'], 10_000)).kind === 'ok';
  }

  /** The arguments for one scan. The wrapper owns the process; this owns the flags. */
  private scanArguments(target: ScanTarget): string[] {
    const targetPath = target.identifier;

      // Determine command based on target type
      let command: string;
      if (target.type === 'container') {
        command = 'image';
      } else if (target.metadata?.['git']) {
        command = 'repo';
      } else {
        command = 'fs';
      }

      const args: string[] = [
        command,
        '--format', 'json',
        '--scanners', this.scannersFor(target).join(','),
        // Trivy requires upper-case severity values.
        '--severity', (this.config.severity ?? []).map((value) => String(value).toUpperCase()).join(','),
      ];

      // Add skip-update for air-gapped environments if configured
      if (this.config.skipUpdate) {
        args.push('--skip-db-update');
      }

      // Add ignore unfixed vulnerabilities if configured
      if (this.config.ignoreUnfixed) {
        args.push('--ignore-unfixed');
      }

      // Always named, never implied. trivy also reads a `trivy.yaml` from the
      // working directory, and one there that sets `cache-dir` would have the
      // scan read a database this adapter then described incorrectly. One place
      // decides where the database is, and it is the same one that reports it.
      args.push('--cache-dir', this.cacheDirectory());

      // The same move for logging. trivy's `pkg_num` on stderr is the only
      // evidence of how many packages it matched, and the coverage rule needs
      // it; a `TRIVY_QUIET=true` or a `quiet: true` in `trivy.yaml` would take
      // it away and every clean image would then be reported as unverifiable.
      // The stream is captured, not shown, so this costs a reader nothing.
      args.push('--quiet=false');

    args.push(targetPath);
    return args;
  }

  /**
   * Which of trivy's scanners this target gets.
   *
   * A repository scan checks dependencies, leaked secrets and IaC
   * misconfigurations: with only `vuln` a Dockerfile or Terraform file is never
   * examined. An image scan is different in one way that matters — trivy's
   * misconfiguration scanner reads the image *config* against a checks bundle it
   * downloads on first use, which is a network fetch a scan of a local image
   * should not need. Trivy's own default for `trivy image` is `vuln,secret`, and
   * following it keeps an air-gapped image scan offline.
   */
  private scannersFor(target: ScanTarget): readonly string[] {
    const configured = this.config.scanners;
    if (configured && configured.length > 0) return configured;
    return target.type === 'container' ? this.DEFAULT_IMAGE_SCANNERS : this.DEFAULT_SCANNERS;
  }

  /**
   * What one image scan covered, read from trivy's own report and its database
   * record.
   *
   * This is the per-adapter accounting for a target where "how much of it was
   * looked at" is not self-evident: an image whose OS is not detected has no
   * distro advisory feed to match against, and one built on an end-of-support
   * distribution is matched against advisories that have stopped. Both are
   * stated rather than folded into a finding count.
   */
  private accountForContainer(
    document: TrivyDocument,
    findings: ScanFinding[],
    stderr: string,
  ): ContainerAccounting {
    const metadata = document.Metadata ?? {};
    const os = metadata.OS?.Family
      ? { family: metadata.OS.Family, name: metadata.OS.Name ?? '', eosl: metadata.OS.EOSL === true }
      : null;

    const classOf = (result: TrivyResult): string =>
      String(result.Class ?? (result.Misconfigurations ? 'config' : result.Secrets ? 'secret' : '')).toLowerCase();
    const results = document.Results ?? [];
    const languageResults = results.filter((result) => classOf(result).startsWith('lang-pkgs')).length;
    const osResults = results.filter((result) => classOf(result).startsWith('os-pkgs')).length;

    const digests = (metadata.Layers ?? [])
      .map((layer) => layer.Digest)
      .filter((digest): digest is string => typeof digest === 'string' && digest.length > 0);

    // What trivy itself says it matched. A result row is written for an image
    // whose package database is empty as well as for one with fifteen packages
    // in it, so the row count says nothing; `pkg_num` is trivy counting, and its
    // own warning is the same fact in words for the case it detects.
    const matched = packagesMatched(stderr);
    const noPackageDatabase = /No OS package is detected/i.test(stderr);
    const nothingToMatch = noPackageDatabase || (os !== null && matched === 0);
    // trivy names the advisory repository it attached to each detection line. An
    // empty one with a package count above zero is a distribution version no
    // feed covers: the packages were read and nothing was compared against them.
    const detectionLines = [...stderr.matchAll(/Detecting vulnerabilities[^\n]*/g)].map((match) => match[0]);
    const withoutRepository =
      detectionLines.length > 0 &&
      detectionLines.every((line) => /repository=""/.test(line)) &&
      (matched ?? 0) > 0;

    const database = this.readDatabaseMetadata();
    const notInspected: string[] = [];
    // Why the package axis has no answer, kept beside the axis rather than in
    // the general list: it is the one thing a reader must not mistake for a
    // clean result, and it is `not_applicable` rather than `unknown` whenever
    // the reason is that the image has no packages to match.
    let packages: ContainerAccounting['packages'];
    if (!os) {
      packages = {
        os: osResults,
        language: languageResults,
        matched,
        state: 'not_applicable',
        reason:
          'no operating system was detected in the image, so it has no distro package database and no OS package was matched against an advisory feed',
      };
    } else if (nothingToMatch) {
      packages = {
        os: osResults,
        language: languageResults,
        matched,
        state: 'not_applicable',
        reason: `${os.family} ${os.name} was detected but trivy found no installed-package database in it, so no OS package was matched against an advisory feed`,
      };
    } else if (withoutRepository) {
      packages = {
        os: osResults,
        language: languageResults,
        matched,
        state: 'not_applicable',
        reason: `${os.family} ${os.name} shipped ${matched} packages, but no advisory feed covers that distribution version, so none of them was compared against an advisory`,
      };
    } else if (matched === null) {
      packages = {
        os: osResults,
        language: languageResults,
        matched,
        state: 'unknown',
        reason:
          'trivy did not say how many packages it matched, so the number of packages checked is unknown',
      };
    } else {
      packages = { os: osResults, language: languageResults, matched, state: 'complete' };
    }
    if (languageResults === 0) {
      notInspected.push(
        'trivy found no dependency manifest or lockfile in the image, so application dependencies were not examined',
      );
    }
    if (os?.eosl) {
      notInspected.push(
        `${os.family} ${os.name} is end-of-support, so the distribution no longer publishes advisories for it and the newest versions are matched only against the advisories it published before it stopped`,
      );
    }
    if (database.state === 'stale') {
      notInspected.push(`the vulnerability database expired: ${database.reason ?? 'past its next-update time'}`);
    }
    if (database.state === 'unknown') {
      notInspected.push(`which database trivy used is unknown: ${database.reason ?? 'it reported no readable record'}`);
    }
    if (digests.length === 0) {
      notInspected.push(
        'trivy listed no layer digests for the image, so which of its layers it opened cannot be stated',
      );
    }

    return {
      reference: document.ArtifactName ?? null,
      digest: imageDigestOf(metadata),
      architecture: metadata.ImageConfig?.architecture ?? metadata.Architecture ?? null,
      os,
      layers: digests.length > 0 ? { reported: digests.length, digests } : null,
      packages,
      database,
      notInspected,
    };
  }

  /**
   * Trivy's record of the advisory database, from the cache it lives in.
   *
   * trivy downloads `trivy.db` beside a `metadata.json` holding its version and
   * the instant it considers itself out of date; `NeedsUpdate` in trivy's own
   * client compares that instant to now. Reading it here means the report can
   * say which advisories a result was matched against, instead of a reader
   * assuming it was today's.
   */
  private readDatabaseMetadata(): ContainerAccounting['database'] {
    const cache = this.cacheDirectory();
    const path = join(cache, 'db', 'metadata.json');
    let raw: string;
    try {
      raw = readFileSync(path, 'utf8');
    } catch {
      // No record where the scan was told to look, so no age. Unknown is not
      // current: a run that found nothing against it cannot be called clean.
      return {
        state: 'unknown',
        path: cache,
        version: null,
        updatedAt: null,
        nextUpdate: null,
        ageDays: null,
        reason: `no vulnerability database record at ${path}`,
      };
    }

    let parsed: TrivyDatabaseMetadata;
    try {
      parsed = JSON.parse(raw) as TrivyDatabaseMetadata;
    } catch {
      return {
        state: 'unknown',
        path: cache,
        version: null,
        updatedAt: null,
        nextUpdate: null,
        ageDays: null,
        reason: `${path} is not readable JSON`,
      };
    }

    const updatedAt = parsed.UpdatedAt ?? parsed.DownloadedAt ?? null;
    const updated = updatedAt ? Date.parse(updatedAt) : Number.NaN;
    const nextUpdate = parsed.NextUpdate ?? null;
    const due = nextUpdate ? Date.parse(nextUpdate) : Number.NaN;
    const ageDays = Number.isFinite(updated) ? Math.floor((Date.now() - updated) / 86_400_000) : null;

    if (!Number.isFinite(due)) {
      return {
        state: 'unknown',
        path: cache,
        version: parsed.Version ?? null,
        updatedAt,
        nextUpdate,
        ageDays,
        reason: `${path} names no next-update time`,
      };
    }

    return {
      state: Date.now() >= due ? 'stale' : 'fresh',
      path: cache,
      version: parsed.Version ?? null,
      updatedAt,
      nextUpdate,
      ageDays,
      ...(Date.now() >= due
        ? { reason: `built ${nextUpdate} and past its next-update time` }
        : {}),
    };
  }

  /**
   * Where trivy keeps its database.
   *
   * `--cache-dir`, then `TRIVY_CACHE_DIR`, then trivy's own default of
   * `$XDG_CACHE_HOME/trivy` (or `~/.cache/trivy`) — the same order trivy itself
   * resolves, so the adapter reads the record for the database the scan used.
   */
  private cacheDirectory(): string {
    if (this.config.cacheDir) return this.config.cacheDir;
    const fromEnvironment = process.env['TRIVY_CACHE_DIR'];
    if (fromEnvironment) return fromEnvironment;
    const xdg = process.env['XDG_CACHE_HOME'];
    return join(xdg && xdg.length > 0 ? xdg : join(homedir(), '.cache'), 'trivy');
  }

  /**
   * Parses a captured `trivy --format json` document into findings.
   * Exported for tests so the parser can be checked without the binary.
   */
  parseOutput(rawOutput: string, root?: string): ScanFinding[] {
    return this.standardizeFindings(this.parseResult(this.readDocument(rawOutput), root));
  }

  /**
   * The directory trivy reported paths relative to. A container scan has none:
   * trivy names layers there, not files.
   */
  private scanRoot(target: ScanTarget): string | undefined {
    return target.type === 'container' ? undefined : target.identifier;
  }

  /**
   * Parses Trivy JSON output into TrivyFinding objects.
   * 
   * @param {string} rawOutput - Raw JSON string from Trivy CLI
   * @returns {TrivyFinding[]} Array of parsed findings
   */
  /**
   * The report document, or a thrown error.
   *
   * The wrapper owns the decision that this report is non-empty; this owns what
   * shape it must have. Anything else is a document trivy did not write, and
   * saying so is what stops it reading as a clean tree.
   *
   * Looked for a partial-failure field and there is none: trivy's report is
   * `Results` and nothing else that names a failure (`aquasecurity/trivy`
   * `pkg/types/report.go`), and a scan that could not finish exits non-zero.
   */
  private readDocument(rawOutput: string, allowEmptyResults = false): TrivyDocument {
    const parsed = JSON.parse(rawOutput) as TrivyDocument;
    if (Array.isArray(parsed?.Results)) return parsed;
    // trivy omits `Results` entirely when it has nothing to report — an image
    // with no OS and no package files produces exactly that document — and
    // always writes its own identifying fields above it. `allowEmptyResults` is
    // the caller saying that for this target that document is a result, and the
    // container accounting then decides whether zero results is an answer or a
    // refusal. Without it, a missing `Results` stays a parse error: the
    // difference between "trivy found nothing" and "trivy's report is missing"
    // is the whole point of this file.
    if (
      allowEmptyResults &&
      parsed &&
      typeof parsed === 'object' &&
      (parsed.SchemaVersion !== undefined || parsed.ArtifactName)
    ) {
      return { ...parsed, Results: [] };
    }
    throw new Error('trivy report has no `Results` array');
  }

  private parseResult(parsed: TrivyDocument, root?: string): TrivyFinding[] {
    const findings: TrivyFinding[] = [];
    for (const result of parsed.Results ?? []) {
      // Process vulnerabilities
      const vulnerabilities = result.Vulnerabilities || result.vulnerabilities || [];
      
      if (Array.isArray(vulnerabilities)) {
        for (const vuln of vulnerabilities) {
          const finding = this.createFindingFromVulnerability(vuln, result, root);
          findings.push(finding);
        }
      }

      // Process secrets (misconfigurations/secrets scanner)
      const secrets = result.Secrets || result.secrets || [];
      
      if (Array.isArray(secrets)) {
        for (const secret of secrets) {
          const finding = this.createFindingFromSecret(secret, result, root);
          findings.push(finding);
        }
      }

      // Process misconfigurations
      const misconfigs = result.Misconfigurations || result.misconfigurations || [];
      
      if (Array.isArray(misconfigs)) {
        for (const misconfig of misconfigs) {
          const finding = this.createFindingFromMisconfiguration(misconfig, result, root);
          findings.push(finding);
        }
      }
    }

    return findings;
  }

  /**
   * Creates a TrivyFinding from a vulnerability entry.
   */
  private createFindingFromVulnerability(vuln: any, result: any, root?: string): TrivyFinding {
    const cvss = this.extractCvssScore(vuln.CVSS || vuln.cvss);
    
    return {
      id: vuln.VulnerabilityID || vuln.vulnerabilityId || randomUUID(),
      tool: 'trivy',
      severity: this.mapSeverity(vuln.Severity || vuln.severity || 'UNKNOWN'),
      title: vuln.Title || vuln.title || vuln.VulnerabilityID || 'Unknown Vulnerability',
      description: vuln.Description || vuln.description || '',
      pkgName: vuln.PkgName || vuln.pkgName || vuln.PkgPath || 'unknown',
      pkgVersion: vuln.InstalledVersion || vuln.installedVersion || 'unknown',
      fixedVersion: vuln.FixedVersion || vuln.fixedVersion || 'not-fixed',
      cvss: cvss ? { v3Score: cvss } : undefined,
      location: {
        file: reportedPath(result.Target || result.target || vuln.PkgPath, root),
      },
      cwe: vuln.CweIDs?.[0] || vuln.cweId,
      category: 'vulnerability',
      metadata: {
        vulnerabilityId: vuln.VulnerabilityID || vuln.vulnerabilityId,
        pkgName: vuln.PkgName || vuln.pkgName,
        pkgVersion: vuln.InstalledVersion || vuln.installedVersion,
        fixedVersion: vuln.FixedVersion || vuln.fixedVersion,
        primaryUrl: vuln.PrimaryURL || vuln.primaryUrl,
        references: vuln.References || vuln.references,
        publishedDate: vuln.PublishedDate,
        lastModifiedDate: vuln.LastModifiedDate,
        scoreSource: vuln.ScoreSource,
        dataSource: vuln.DataSource,
        // Which layer of the image carries the vulnerable package. For an image
        // scan this is the "where" a path cannot give: the finding lives in a
        // layer digest, not at a line on disk.
        layerDigest: vuln.Layer?.Digest,
      }
    };
  }

  /**
   * Creates a TrivyFinding from a secret entry.
   */
  private createFindingFromSecret(secret: any, result: any, root?: string): TrivyFinding {
    return {
      id: randomUUID(),
      tool: 'trivy',
      severity: this.mapSeverity(secret.Severity || 'HIGH'),
      title: `Secret detected: ${secret.Title || secret.RuleID || 'Unknown'}`,
      description: secret.Match || secret.Description || 'Hardcoded secret detected',
      location: {
        file: reportedPath(result.Target || result.target || secret.Target, root),
        line: secret.StartLine || secret.startLine,
      },
      category: 'secret',
      metadata: {
        ruleId: secret.RuleID || secret.ruleId,
        category: secret.Category || secret.category,
        match: secret.Match,
      }
    };
  }

  /**
   * Creates a TrivyFinding from a misconfiguration entry.
   */
  private createFindingFromMisconfiguration(misconfig: any, result: any, root?: string): TrivyFinding {
    const file = reportedPath(result.Target || result.target, root);
    const line = misconfig.CauseMetadata?.StartLine || misconfig.startLine;
    // Trivy's `ID` is the rule (DS-0002), not the result: two files violating
    // one rule would otherwise be one finding. The result's identity is the
    // rule at a place, the same shape checkov and kics use.
    const ruleId = misconfig.ID || misconfig.id;
    return {
      id: `${ruleId ?? 'unknown'}:${file ?? 'unknown'}:${line ?? 0}`,
      tool: 'trivy',
      severity: this.mapSeverity(misconfig.Severity || misconfig.severity || 'MEDIUM'),
      title: misconfig.Title || misconfig.title || 'Misconfiguration',
      description: misconfig.Description || misconfig.description || misconfig.Message || '',
      location: {
        file,
        line,
      },
      // DS002 and friends, at the top level: a caller identifies a finding by
      // its rule, not by reaching into metadata for it.
      ruleId,
      category: 'misconfiguration',
      metadata: {
        // Trivy's rule id for a misconfiguration is its `ID` (DS-0001). It is
        // exposed as `ruleId` so a caller can identify the finding without
        // reaching for the title; the orchestrator reads this key.
        ruleId,
        type: misconfig.Type,
        resolution: misconfig.Resolution,
        references: misconfig.References,
      }
    };
  }

  /**
   * Maps Trivy severity levels to standardized ScanSeverity.
   */
  private mapSeverity(severity: string): ScanSeverity {
    const normalized = severity.toUpperCase();
    switch (normalized) {
      case 'CRITICAL':
        return 'critical';
      case 'HIGH':
        return 'high';
      case 'MEDIUM':
        return 'medium';
      case 'LOW':
        return 'low';
      case 'UNKNOWN':
      default:
        return 'info';
    }
  }

  /**
   * Extracts the CVSS v3 score from Trivy CVSS data structure.
   */
  private extractCvssScore(cvss: any): number | undefined {
    if (!cvss || typeof cvss !== 'object') return undefined;

    // Try CVSS v3 scores from various sources (in order of preference)
    if (cvss.nvd?.V3Score !== undefined) return cvss.nvd.V3Score;
    if (cvss.redhat?.V3Score !== undefined) return cvss.redhat.V3Score;
    if (cvss.ghsa?.V3Score !== undefined) return cvss.ghsa.V3Score;
    if (cvss.glad?.V3Score !== undefined) return cvss.glad.V3Score;

    // Fallback to CVSS v2 if v3 not available
    if (cvss.nvd?.V2Score !== undefined) return cvss.nvd.V2Score;
    if (cvss.redhat?.V2Score !== undefined) return cvss.redhat.V2Score;

    // Direct v3Score/v2Score fields
    if (cvss.v3Score !== undefined) return cvss.v3Score;
    if (cvss.v2Score !== undefined) return cvss.v2Score;

    return undefined;
  }

  /**
   * Converts TrivyFinding objects to standardized ScanFinding format.
   */
  private standardizeFindings(findings: TrivyFinding[]): ScanFinding[] {
    return findings.map(finding => ({
      id: finding.id,
      tool: 'trivy',
      severity: finding.severity,
      title: finding.title,
      description: finding.description,
      remediation: finding.fixedVersion && finding.fixedVersion !== 'not-fixed' 
        ? `Upgrade to version ${finding.fixedVersion}` 
        : undefined,
      location: finding.location,
      cwe: finding.cwe,
      // Kept at the top level, where every adapter puts it and where the
      // contract document reads it; the metadata copy stays for callers that
      // already read that.
      ruleId: finding.ruleId,
      category: finding.category,
      metadata: finding.category === 'vulnerability'
        ? {
            ...finding.metadata,
            vulnerabilityId: finding.id,
            pkgName: finding.pkgName,
            pkgVersion: finding.pkgVersion,
            fixedVersion: finding.fixedVersion,
          }
        : finding.metadata,
    }));
  }

}

/**
 * Factory function to create a TrivyScanner instance.
 * 
 * @param {TrivyConfig} config - Configuration for the Trivy scanner
 * @returns {TrivyScanner} Configured TrivyScanner instance
 */
export function createTrivyScanner(config: TrivyConfig): TrivyScanner {
  return new TrivyScanner(config);
}