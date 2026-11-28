/**
 * The deployment topology Arniko measures from files on disk.
 *
 * Every conclusion in this module carries the manifest and the line it came
 * from. A reachability claim with no field reference is not a measurement, and
 * the scoring contract treats an unmeasured factor as unknown (0.5) rather than
 * safe — so a conclusion this module cannot point at is reported as `unknown`,
 * never as `none`.
 *
 * The only inputs are Kubernetes manifests, compose files and Dockerfiles in the
 * analysed tree. There is no cloud API call and no cluster access: what a file
 * says is what is measured, and nothing else is inferred beyond the mechanism the
 * platform itself applies to that field (marked `basis: 'inferred'`).
 */

/** Where a service can be reached from, in the terms the exposure factor needs. */
export type Reachability = 'internet' | 'cluster' | 'none' | 'unknown';

/** One manifest field a conclusion rests on. */
export interface Evidence {
  /** Repository-relative path of the file, as the walker found it. */
  manifest: string;
  /** 1-based line of the node the value was read from. */
  line: number;
  /** The field, e.g. `spec.type` or `ports[0]`. */
  field: string;
  /** The value as it appears in the file, shortened. */
  value: string;
  /** What this field establishes, in a reader's terms. */
  note: string;
  /**
   * direct: the field states it. inferred: it follows from how the platform
   * applies that field, so a reader may want to check the deployment context.
   */
  basis: 'direct' | 'inferred';
}

export type RiskClass = 'privilege' | 'secret' | 'network';

export type RiskKind =
  | 'privileged'
  | 'privilege-escalation-allowed'
  | 'root-user'
  | 'host-network'
  | 'host-path-mounted'
  | 'host-pid'
  | 'host-ipc'
  | 'capability-added'
  | 'secret-in-env'
  | 'credential-in-manifest'
  | 'secret-in-build-arg'
  | 'secret-in-image-env'
  | 'docker-socket-mounted';

/**
 * A privilege or secret problem the deployment configuration states.
 *
 * Network reachability is not a risk in this sense: it is the `paths` on a
 * service, because it is a placement fact rather than a defect.
 */
export interface ContextRisk {
  kind: RiskKind;
  class: RiskClass;
  severity: 'high' | 'medium' | 'low';
  evidence: Evidence;
}

/**
 * Authentication observed on the path into a service.
 *
 * `user` is a gate on a human identity (ingress auth annotations, an auth proxy
 * sidecar). `transport` is workload identity only (mTLS from a service mesh): it
 * authenticates the caller's workload, not the person behind it. `policy` is an
 * authorization decision at the mesh. The exposure factor's 0.7 bucket cannot
 * express that difference, so the strength travels with the evidence and is
 * printed next to the factor.
 */
export interface AuthEvidence {
  strength: 'user' | 'transport' | 'policy';
  evidence: Evidence;
}

/** One complete route from outside a pod to it, with the fields that establish it. */
export interface ExposurePath {
  to: 'internet' | 'cluster';
  /** One sentence naming the route, e.g. `Service "web" (LoadBalancer)`. */
  summary: string;
  evidence: Evidence[];
}

/** The platform-side facts both parsers emit, before factors and code matching. */
export interface ServiceRecord {
  /** Stable identity: `namespace/name` for Kubernetes, `<dir>/<service>` for compose. */
  id: string;
  source: 'kubernetes' | 'compose';
  name: string;
  workloadKind: string;
  images: string[];
  /** Container ports the workload declares, which is what port-level policy applies to. */
  ports: number[];
  reachability: Reachability;
  paths: ExposurePath[];
  risks: ContextRisk[];
  auth: AuthEvidence[];
  /**
   * Service-mesh sidecar presence. Reported, never scored: a sidecar accepts
   * plaintext unless a PeerAuthentication in STRICT mode requires mTLS, so its
   * presence alone is not an authentication boundary.
   */
  mesh: Evidence[];
}

/** How the exposure factor's bucket is named, using the contract's own vocabulary. */
export type ExposureLabel =
  | 'internet-facing'
  | 'internal-authenticated'
  | 'internal-no-auth-boundary'
  /** Deployed, measured, and reachable from nowhere the manifests describe. */
  | 'not-reachable'
  | 'no-deployment-found'
  | 'unknown';

/** Where an exposure value came from. `measured` is false only when nothing was read. */
export interface ExposureProvenance {
  source: 'manifests' | 'none';
  measured: boolean;
  reachability: Reachability;
  /** The strongest authentication seen on the path, when any. */
  auth: 'user' | 'transport' | 'policy' | null;
  /** Manifests the conclusion rests on, sorted. */
  manifests: string[];
  note: string;
}

/** The exposure factor as the scoring contract defines it. */
export interface ExposureFactor {
  /** 1 | 0.7 | 0.5 | 0.4 | 0.1 — exactly the contract's scale. */
  value: number;
  label: ExposureLabel;
  provenance: ExposureProvenance;
  evidence: Evidence[];
}

/** How a service was joined to a directory of source code. */
export interface CodeMapping {
  /** Repository-relative directory; '' is the repository root. */
  path: string;
  /**
   * Every directory this service's code lives in. A mapping file may name
   * several; the image and convention joins name one. Findings are matched
   * against all of them.
   */
  paths: string[];
  method: 'mapping-file' | 'build-context' | 'image-repository' | 'directory-convention';
  /** The strings compared to make the match, so a reader can disagree with it. */
  reason: string;
  /**
   * Files under `paths` where the code graph found an HTTP entry point, when the
   * caller supplied graph data. Sorted, capped. Empty when nothing was supplied.
   */
  entryPoints: string[];
}

/** A service, its measured exposure, and the code it runs. */
export interface DeploymentService extends ServiceRecord {
  exposure: ExposureFactor;
  /** null when no match was possible. An unmatched service is unknown, not guessed. */
  code: CodeMapping | null;
}

/** What a Dockerfile states about the image it builds. */
export interface BuildFile {
  manifest: string;
  /** Final-stage base image, or null when the file has no FROM. */
  baseImage: string | null;
  /** Ports the image documents with EXPOSE. Documentation: EXPOSE publishes nothing. */
  exposedPorts: Array<{ port: string; line: number }>;
  /** The final USER instruction; null when the file never sets one. */
  user: { value: string; line: number; root: boolean } | null;
  risks: ContextRisk[];
  /** Services whose image or build context this file produces. */
  serviceIds: string[];
}

export interface AnalysedFile {
  manifest: string;
  kind: 'kubernetes' | 'compose' | 'dockerfile' | 'mapping';
}

/** A file that looked like a manifest and was not used, with the reason. */
export interface SkippedFile {
  manifest: string;
  reason: string;
}

/**
 * One entry point from the code graph, in the shape `src/graph` already produces
 * (`Graph.entries`). Passed in by the caller: this module never imports the
 * graph, so either one can be removed without breaking the other.
 */
export interface EntryPointHint {
  /** Repository-relative file. */
  file: string;
  /** `http`, `cli`, `stdin` or `env`. Only `http` says which code serves traffic. */
  kind: string;
  detail?: string;
}

export interface TopologyOptions {
  /**
   * Entry points from the code graph. They break a tie between two directories
   * with the same name in favour of the one that actually serves traffic, and
   * they let a report show which file answers a route. Without them the mapping
   * falls back to paths alone, and says nothing either way.
   */
  entryPoints?: EntryPointHint[];
}

export interface DeploymentTopology {
  /** Files read, sorted, so a reader can see the analysed subset. */
  analysed: AnalysedFile[];
  services: DeploymentService[];
  buildFiles: BuildFile[];
  skipped: SkippedFile[];
  /** Facts a reader should know before trusting the topology. */
  warnings: string[];
}

/** A finding reduced to what exposure needs: the file it was reported in. */
export interface FindingLocation {
  file: string;
  line?: number;
  title?: string;
  severity?: string;
}

/** The exposure a finding would be scored with, and why. */
export interface FindingExposure {
  file: string;
  line?: number;
  title?: string;
  service: string | null;
  codePath: string | null;
  factor: ExposureFactor;
}
