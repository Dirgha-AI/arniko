/**
 * The exposure factor, on the scale the scoring contract defines.
 *
 * From `ARNIKO-BUSINESS.md` §2 (and the same table in the contract):
 *
 *   1.0  internet-facing
 *   0.7  internal but authenticated
 *   0.4  internal, no auth boundary
 *   0.1  deployed, and no manifest in the tree gives it a network path
 *   0.5  unknown: no manifest claims this file at all — an absence of evidence
 *        is not evidence of absence, and an unknown factor is never 0
 *
 * Two judgement calls about where a measurement lands:
 *
 * - A service the manifests place behind an authentication gate is 0.7. Any
 *   gate counts — a user login at the ingress, an auth proxy sidecar, an mTLS
 *   policy, an authorization policy — but the strength travels with the evidence,
 *   because mTLS authenticates the calling workload and not the person behind it.
 * - A service no manifest gives a network path to is 0.1: it is deployed and
 *   reachable from nowhere described in the tree, which is what the contract's
 *   lowest bucket means. A file that no service claims is *unknown* (0.5)
 *   instead, because an absence of evidence is not evidence of absence — the
 *   deployment may live outside this tree.
 */

import type {
  AuthEvidence,
  DeploymentService,
  DeploymentTopology,
  Evidence,
  ExposureFactor,
  ExposureLabel,
  ExposureProvenance,
  FindingExposure,
  FindingLocation,
  Reachability,
  ServiceRecord,
} from './types.js';

/** The contract's scale, named so a caller never re-derives the numbers. */
export const EXPOSURE_SCALE = {
  internetFacing: 1.0,
  internalAuthenticated: 0.7,
  internalNoAuthBoundary: 0.4,
  deployedNotReachable: 0.1,
  unknown: 0.5,
} as const;

export function exposureFactor(record: ServiceRecord): ExposureFactor {
  const evidence = dedupe(record.paths.flatMap((path) => path.evidence));
  const manifests = unique(evidence.map((entry) => entry.manifest));
  const auth = strongestAuth(record.auth);

  const build = (
    value: number,
    label: ExposureLabel,
    note: string,
    authEvidence: Evidence[] = []
  ): ExposureFactor => ({
    value,
    label,
    provenance: {
      source: 'manifests',
      measured: true,
      reachability: record.reachability,
      auth,
      manifests,
      note,
    },
    evidence: [...evidence, ...authEvidence],
  });

  if (record.reachability === 'internet') {
    return build(
      EXPOSURE_SCALE.internetFacing,
      'internet-facing',
      `Measured from ${manifests.length} manifest${manifests.length === 1 ? '' : 's'}: ${describeInternet(record)}`
    );
  }

  if (record.reachability === 'cluster' && record.auth.length > 0) {
    return build(
      EXPOSURE_SCALE.internalAuthenticated,
      'internal-authenticated',
      `Reachable from inside the cluster only, behind ${describeAuth(record.auth)}.`,
      record.auth.map((entry) => entry.evidence)
    );
  }

  if (record.reachability === 'cluster') {
    return build(
      EXPOSURE_SCALE.internalNoAuthBoundary,
      'internal-no-auth-boundary',
      'Reachable from inside the cluster only, with no authentication boundary in the analysed manifests.'
    );
  }

  if (record.reachability === 'none') {
    return build(
      EXPOSURE_SCALE.deployedNotReachable,
      'not-reachable',
      'Deployed, and no manifest in the analysed tree publishes it: no Service selects it, no port is published, no Ingress routes to it.'
    );
  }

  return {
    value: EXPOSURE_SCALE.unknown,
    label: 'unknown',
    provenance: {
      source: 'manifests',
      measured: false,
      reachability: 'unknown',
      auth: null,
      manifests,
      note: 'A manifest describes this service but its exposure could not be determined from it, so the factor stays at the unknown value rather than collapsing to safe.',
    },
    evidence,
  };
}

/** The factor for a path no service claims: unknown, measured false. */
export function unknownExposure(note: string): ExposureFactor {
  return {
    value: EXPOSURE_SCALE.unknown,
    label: 'unknown',
    provenance: {
      source: 'none',
      measured: false,
      reachability: 'unknown',
      auth: null,
      manifests: [],
      note,
    },
    evidence: [],
  };
}

/**
 * The exposure a finding at `file` would be scored with: the exposure of the
 * service whose code contains it. A path inside two mapped directories belongs to
 * the deeper one, so a monorepo's `services/api/internal` beats `services`.
 */
export function exposureForFile(
  topology: DeploymentTopology,
  file: string,
  root?: string
): { service: DeploymentService | null; factor: ExposureFactor } {
  const normalised = repositoryPath(file, root);

  let best: { service: DeploymentService; length: number } | null = null;
  for (const service of topology.services) {
    if (!service.code) continue;
    for (const path of service.code.paths) {
      const matches = path === '' || normalised === path || normalised.startsWith(`${path}/`);
      if (!matches) continue;
      if (!best || path.length > best.length) best = { service, length: path.length };
    }
  }
  if (best) return { service: best.service, factor: best.service.exposure };

  return {
    service: null,
    factor: unknownExposure(
      topology.services.length === 0
        ? 'No deployment manifest was found in the analysed tree, so this finding’s exposure is not known.'
        : `No service in the analysed manifests claims ${file}, so its deployment is not known; the deployment may live outside this tree.`
    ),
  };
}

export function exposureForFindings(
  topology: DeploymentTopology,
  findings: FindingLocation[],
  root?: string
): FindingExposure[] {
  return findings.map((finding) => {
    const resolved = exposureForFile(topology, finding.file, root);
    return {
      file: finding.file,
      ...(finding.line === undefined ? {} : { line: finding.line }),
      ...(finding.title === undefined ? {} : { title: finding.title }),
      service: resolved.service?.id ?? null,
      codePath: resolved.service?.code?.path ?? null,
      factor: resolved.factor,
    };
  });
}

/**
 * A finding's path as the topology knows it: repository-relative. Scanner output
 * often carries the absolute path it was given, which no mapping matches, so a
 * path under `root` is made relative to it.
 */
function repositoryPath(file: string, root?: string): string {
  const normalised = file.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!root) return normalised;
  const base = root.replace(/\\/g, '/').replace(/\/+$/, '');
  if (base === '' || !normalised.startsWith('/')) return normalised;
  if (normalised === base) return '';
  return normalised.startsWith(`${base}/`) ? normalised.slice(base.length + 1) : normalised;
}

function strongestAuth(auth: AuthEvidence[]): ExposureProvenance['auth'] {
  if (auth.some((entry) => entry.strength === 'user')) return 'user';
  if (auth.some((entry) => entry.strength === 'policy')) return 'policy';
  if (auth.some((entry) => entry.strength === 'transport')) return 'transport';
  return null;
}

function describeAuth(auth: AuthEvidence[]): string {
  const labels: Record<AuthEvidence['strength'], string> = {
    user: 'a user authentication gate',
    policy: 'an authorization policy',
    transport: 'transport authentication only (mTLS between workloads, not a user login)',
  };
  const strengths = unique(auth.map((entry) => labels[entry.strength]));
  return strengths.join(' and ');
}

function describeInternet(record: ServiceRecord): string {
  const path = record.paths.find((candidate) => candidate.to === 'internet');
  return path ? path.summary : 'a manifest publishes a route to it.';
}

function dedupe(evidence: Evidence[]): Evidence[] {
  const seen = new Set<string>();
  const out: Evidence[] = [];
  for (const entry of evidence) {
    const key = `${entry.manifest}:${entry.line}:${entry.field}:${entry.value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(entry);
  }
  return out.sort((left, right) => {
    if (left.manifest !== right.manifest) return left.manifest.localeCompare(right.manifest);
    return left.line - right.line;
  });
}

function unique<T>(values: T[]): T[] {
  return [...new Set(values)];
}

export type { Reachability };
