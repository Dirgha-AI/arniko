/**
 * Verification harness — types.
 *
 * The judgement contract (plans/ARNIKO-CONTRACT.md §2) says `exploitable`
 * requires executable proof and that model consensus never grants it. This
 * module is the only thing in Arniko allowed to move a finding to
 * `exploitable`, and it does so by running a check and reading the result.
 *
 * Three outcomes exist and no more. `inconclusive` is not a soft `proven`: a
 * check that never ran, timed out, or failed for its own reasons proves
 * nothing, and the record says which of those happened.
 */

/** The CWEs v1 has a template for. Anything else is refused, not guessed. */
export type SupportedCwe = 'CWE-89' | 'CWE-78' | 'CWE-22' | 'CWE-95';

export const SUPPORTED_CWES: readonly SupportedCwe[] = ['CWE-89', 'CWE-78', 'CWE-22', 'CWE-95'];

/**
 * The CWEs a proof record can carry. The request driver decides three the
 * templates do not: CWE-79, because a reflected marker is visible in a response;
 * CWE-502, because a pickle that runs a command leaves a file behind; and CWE-90,
 * which it refuses with a reason because an LDAP injection's effect lives in a
 * directory server the sandbox cannot reach.
 */
export type ProofCwe = SupportedCwe | 'CWE-79' | 'CWE-90' | 'CWE-502';

export type Verdict = 'proven' | 'not-reproducible' | 'inconclusive';

/**
 * A finding's verification state. Only `proven` — produced by an executed
 * check — may be promoted to `exploitable`.
 */
export type FindingVerificationState = 'unverified' | 'exploitable' | 'not-reproducible' | 'inconclusive';

export interface FindingRef {
  /** Path relative to the project root, as reported by the scanner. */
  file: string;
  /** 1-based line of the vulnerable sink call. */
  line: number;
  cwe?: string;
  /** Optional symbol hint; the probe discovers the real one and records it. */
  symbol?: string;
  /** The contract finding's id, used to ask the graph about this finding. */
  id?: string;
  /** The scanner that reported it, carried into the reachability query. */
  scanner?: string;
  rule?: string | null;
  title?: string;
}

/**
 * The graph's answer, taken from the provider the rest of the pipeline uses.
 *
 * `src/judge/types.ts` defines `ReachabilityProvider` as the one hole the
 * contract needs into the graph, and the scan pipeline implements it with
 * `GraphReachabilityProvider`. The verifier takes that same provider rather than
 * re-deriving reachability — two independent answers to the same question is how
 * a product starts contradicting itself.
 */
export interface ReachabilitySummary {
  /** Provider id and version, so a record names what answered. */
  id: string;
  version: string;
  status: 'analysed' | 'inconclusive' | 'unavailable';
  reachable?: boolean;
  sinkConfirmed?: boolean;
  analysisId?: string;
  reason?: string;
}

export interface VerificationRequest {
  finding: FindingRef;
  /** Project directory under test. Defaults to the current working directory. */
  projectRoot?: string;
  /**
   * Directory holding `node_modules` for the language runtime. Defaults to the
   * project root; a test fixture that has no dependencies of its own points
   * this at the repository that does.
   */
  frameworkRoot?: string;
  /** Override framework detection from the manifest. */
  framework?: FrameworkName;
  /** Wall-clock limit for the sandboxed run. */
  timeoutMs?: number;
  /** Memory limit for the sandboxed run. */
  memoryMb?: number;
  /**
   * The graph, as the scan pipeline builds it. Probed once per verification; an
   * analysis that completed and found no path stops the run before a container
   * is spent.
   */
  reachabilityProvider?: ReachabilityProbe;
  /**
   * A reachability result the caller already has, from a scan document or a
   * previous run. Used instead of probing the provider.
   */
  reachabilityResult?: ReachabilityOutcome;
}

export type FrameworkName = 'vitest' | 'jest' | 'pytest';

export interface FrameworkDetection {
  name: FrameworkName;
  language: 'typescript' | 'javascript' | 'python';
  /** Where the detection came from, e.g. "package.json devDependencies: vitest". */
  evidence: string;
}

/** A single file the generated check consists of. Paths are relative to the check root. */
export interface GeneratedFile {
  path: string;
  contents: string;
}

/**
 * What a template produced. `proofAssertion` and `controlAssertion` are the
 * machine tags the runner looks for; a run that does not report them is
 * inconclusive, whatever its exit code.
 */
export interface GeneratedCheck {
  framework: FrameworkName;
  files: GeneratedFile[];
  /**
   * How many assertions the check contains. The runner requires the reporter to
   * have seen at least this many: an assertion that never ran, because an async
   * body never executed or a file failed to parse, cannot be a proof.
   */
  minAssertions: number;
  /** Marker string carried by the assertion that fails when the effect occurs. */
  proofAssertion: string;
  /** Marker string carried by the assertion that fails when the harness is wired wrong. */
  controlAssertion: string;
  /** One line on what the check asserts, for the record. */
  description: string;
}

/** The target a template is generated for: the sink, its caller, and the tainted parameter. */
export interface ResolvedTarget {
  file: string;
  line: number;
  cwe: SupportedCwe;
  framework: FrameworkName;
  language: FrameworkDetection['language'];
  /** Exported function the check invokes. */
  symbol: string;
  /** All parameters of that function, in order. */
  params: string[];
  /** Indexes of the parameters the sink consumes. */
  taintedParams: number[];
  /** The sink call, normalised to one line, for the record and the template. */
  sinkCall: string;
  /** The enclosing function is `async`; the generated check has to await it. */
  async: boolean;
  /** Driver module the sink uses, when the template needs to know (CWE-89). */
  driver?: string;
  /** Module specifier the generated check imports. */
  moduleSpecifier: string;
  /** Path of the target module inside the sandbox copy of the project. */
  sandboxPath: string;
}

/** Why a target could not be resolved. Carries the reason, never a guess. */
export interface UnresolvedTarget {
  resolved: false;
  reason: string;
}

export interface ExecutionResult {
  backend: 'docker';
  image: string;
  imageId?: string;
  /** The exact argv executed inside the container. */
  argv: string[];
  network: 'none';
  readOnlySourceMount: boolean;
  memoryLimitMb: number;
  wallClockLimitMs: number;
  exitCode: number | null;
  timedOut: boolean;
  durationMs: number;
  stdout: string;
  stderr: string;
}

export interface FailedAssertion {
  /** Machine tag carried by the assertion, e.g. `ARNIKO_PROOF:cwe-89:sql-leak`. */
  id: string;
  message: string;
  test: string;
}

/**
 * How the proof was attempted.
 *
 * `function_call` drives a module-level function with a tainted argument;
 * `http_request` starts the target and posts the payload through the route the
 * graph recorded. They are worth telling apart in the result, because they
 * answer different questions and reach different code: a handler that reads an
 * ambient request can only be reached by making the request.
 */
export type ProofMechanism = 'function_call' | 'http_request';

/** The request-level half of a proof record: which route, which channel, what was seen. */
export interface RequestProofDetail {
  target: {
    file: string;
    path: string;
    verb: string;
    routeLine: number;
    handler?: string;
    /** Where the parameter names came from. */
    namesFrom: 'request-accessors' | 'file-stem';
    /** Channels tried, in the order they were tried. */
    channels: Array<{ channel: string; names: string[] }>;
  };
  /** The server's lifecycle, as observed. */
  boot: { started: boolean; seconds: number; port: number };
  attempts: Array<{
    id: string;
    channel: string;
    name: string;
    payload: string;
    status: number | null;
    /** Positive evidence the payload reached the response path. */
    arrived: boolean;
    /** The injection's effect was observed. */
    effect: boolean;
  }>;
  /** The attempt that carried the proof or the refutation. */
  witness?: { id: string; channel: string; name: string; status: number | null };
}

export interface ProofRecord {
  runId: string;
  verdict: Verdict;
  /** Why this verdict, in one sentence. */
  reason: string;
  /** How the attempt was made. */
  mechanism: ProofMechanism;
  cwe: ProofCwe;
  finding: FindingRef;
  /** Present on an `http_request` record. */
  request?: RequestProofDetail;
  target?: {
    file: string;
    line: number;
    symbol: string;
    params: string[];
    taintedParams: number[];
    sinkCall: string;
    framework: FrameworkName;
    driver?: string;
  };
  check?: {
    framework: FrameworkName;
    description: string;
    files: GeneratedFile[];
    command: string[];
  };
  execution?: ExecutionResult;
  /** What the graph answered, and what the run did about it. */
  reachability?: ReachabilitySummary;
  /** The failing assertion that constitutes the proof. Absent unless `proven`. */
  assertion?: FailedAssertion;
  startedAt: string;
  finishedAt: string;
}

export interface Verifier {
  /**
   * Generate a check for the finding and execute it in a sandbox.
   * Never throws for a finding it cannot verify: that is `inconclusive`.
   */
  verify(request: VerificationRequest): Promise<ProofRecord>;
}

/**
 * The narrowest view of the judgement contract's provider that this module
 * needs. Structural on purpose: `src/verify` compiles and tests without
 * importing the judge, and any object implementing `ReachabilityProvider` fits.
 */
export interface ReachabilityProbe {
  readonly id: string;
  readonly version: string;
  probe(query: {
    readonly findingId: string;
    readonly scanner: string;
    readonly rule: string | null;
    readonly file: string | null;
    readonly line: number | null;
    readonly title: string;
  }): Promise<ReachabilityOutcome>;
}

/** The contract's `ReachabilityResult`, restated structurally. */
export type ReachabilityOutcome =
  | {
      status: 'analysed';
      analysisId: string;
      reachable: boolean;
      sinkConfirmed: boolean;
      path: { qualifiedName: string; file: string; line: number; inference: string; bindingId: string | null }[];
    }
  | { status: 'inconclusive'; analysisId: string; reason: string }
  | { status: 'unavailable'; reason: string };
