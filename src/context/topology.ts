/**
 * Assembling one topology from the manifests in a tree.
 *
 * Kubernetes manifests and compose files each describe services, so both are
 * parsed and merged into one list; Dockerfiles carry facts about the image a
 * service runs, so a Dockerfile a compose file builds is linked to that service
 * and its privilege facts join the service's own.
 *
 * The output is deterministic: same tree, same bytes. Services are ordered by
 * how strongly they are exposed and then by id, evidence by file and line, and
 * every list is sorted before it is returned.
 */

import { isComposeFile, parseCompose } from './compose.js';
import { discover } from './discover.js';
import { parseDockerfiles } from './dockerfile.js';
import { exposureFactor } from './exposure.js';
import { parseKubernetes } from './kubernetes.js';
import { loadMappingFile, MAPPING_FILE, mapServiceToCode } from './mapping.js';
import type {
  AnalysedFile,
  BuildFile,
  ContextRisk,
  DeploymentService,
  DeploymentTopology,
  ServiceRecord,
  SkippedFile,
  TopologyOptions,
} from './types.js';

const REACHABILITY_RANK: Record<ServiceRecord['reachability'], number> = {
  internet: 0,
  cluster: 1,
  none: 2,
  unknown: 3,
};

export async function buildTopology(root: string, options: TopologyOptions = {}): Promise<DeploymentTopology> {
  const tree = await discover(root);
  const kubernetes = parseKubernetes(tree.yaml);
  const compose = parseCompose(tree.compose);
  const dockerfiles = parseDockerfiles(tree.dockerfiles);
  const mapping = await loadMappingFile(
    root,
    tree.packages,
    tree.directories,
    compose.builds,
    options.entryPoints ?? []
  );

  const warnings = [...kubernetes.warnings, ...compose.warnings, ...mapping.warnings, ...tree.warnings];
  const skipped: SkippedFile[] = [...tree.skipped, ...kubernetes.skipped, ...compose.skipped, ...dockerfiles.skipped];
  const analysed: AnalysedFile[] = [
    ...kubernetes.analysed,
    ...compose.analysed,
    ...dockerfiles.analysed,
    ...mapping.analysed,
  ];

  const records = disambiguate([...kubernetes.records, ...compose.records], warnings);

  const buildFiles = dockerfiles.buildFiles
    .map((buildFile) => linkBuildFile(buildFile, compose.builds, warnings))
    .sort((left, right) => left.manifest.localeCompare(right.manifest));

  const risksByService = new Map<string, ContextRisk[]>();
  for (const buildFile of buildFiles) {
    for (const serviceId of buildFile.serviceIds) {
      const existing = risksByService.get(serviceId) ?? [];
      existing.push(...buildFile.risks);
      risksByService.set(serviceId, existing);
    }
  }

  const services: DeploymentService[] = records.map((record) => {
    const buildRisks = risksByService.get(record.id) ?? [];
    const withRisks: ServiceRecord = {
      ...record,
      risks: sortRisks([...record.risks, ...buildRisks]),
    };
    return {
      ...withRisks,
      exposure: exposureFactor(withRisks),
      code: mapServiceToCode(withRisks, mapping.index),
    };
  });

  services.sort((left, right) => {
    const rank = REACHABILITY_RANK[left.reachability] - REACHABILITY_RANK[right.reachability];
    return rank !== 0 ? rank : left.id.localeCompare(right.id);
  });

  if (analysed.length === 0) {
    warnings.push('No Kubernetes manifest, compose file or Dockerfile was found in the analysed tree.');
  }

  // With graph data in hand, an internet-facing service whose code holds no HTTP
  // entry point is worth saying out loud: the mapping may name the library
  // rather than the thing that answers the route.
  const entryPoints = options.entryPoints ?? [];
  if (entryPoints.length > 0) {
    for (const service of services) {
      if (!service.code || service.reachability !== 'internet') continue;
      if (service.code.entryPoints.length > 0) continue;
      warnings.push(
        `${service.id} is internet-facing but no HTTP entry point from the code graph lives under ${
          service.code.path === '' ? 'the repository root' : service.code.path
        }, so the mapping may name code the route does not reach.`
      );
    }
  }

  const unmatched = services.filter((service) => service.code === null);
  if (unmatched.length > 0) {
    warnings.push(
      `${unmatched.length} service${unmatched.length === 1 ? '' : 's'} could not be matched to a directory in this tree (${unmatched
        .map((service) => service.id)
        .join(', ')}), so findings in code cannot be attributed to them. Add a \`serviceMap\` to ${MAPPING_FILE} to state the mapping.`
    );
  }

  return {
    analysed: sortAnalysed(analysed),
    services,
    buildFiles,
    skipped: sortSkipped(skipped),
    warnings: [...new Set(warnings)].sort(),
  };
}

/**
 * Two compose files in one directory can define the same service name. The
 * second gets its file name in the id so neither record silently replaces the
 * other, and the collision is reported.
 */
function disambiguate(records: ServiceRecord[], warnings: string[]): ServiceRecord[] {
  const seen = new Map<string, number>();
  return records.map((record) => {
    const count = seen.get(record.id) ?? 0;
    seen.set(record.id, count + 1);
    if (count === 0) return record;
    warnings.push(`More than one manifest defines the service "${record.id}"; this one is reported under a suffixed id.`);
    return { ...record, id: `${record.id}#${count + 1}` };
  });
}

function linkBuildFile(
  buildFile: BuildFile,
  builds: Array<{ serviceId: string; context: string; dockerfile: string | null }>,
  warnings: string[]
): BuildFile {
  const serviceIds: string[] = [];
  for (const build of builds) {
    const expected = build.dockerfile ?? (build.context === '' ? 'Dockerfile' : `${build.context}/Dockerfile`);
    if (expected === buildFile.manifest) {
      serviceIds.push(build.serviceId);
      continue;
    }
    // A build context with its own Dockerfile name convention (`Dockerfile.dev`)
    // still belongs to the service when it sits in the same directory.
    if (!build.dockerfile && build.context !== '' && buildFile.manifest.startsWith(`${build.context}/`)) {
      const remainder = buildFile.manifest.slice(build.context.length + 1);
      if (!remainder.includes('/') && /^Dockerfile/i.test(remainder)) serviceIds.push(build.serviceId);
    }
  }

  if (builds.length > 0 && serviceIds.length === 0) {
    warnings.push(
      `${buildFile.manifest} is a Dockerfile that no compose \`build:\` entry names, so its privilege facts are not attributed to a service.`
    );
  }

  return { ...buildFile, serviceIds: [...new Set(serviceIds)].sort() };
}

function sortRisks(risks: ContextRisk[]): ContextRisk[] {
  const order = { high: 0, medium: 1, low: 2 } as const;
  return [...risks].sort((left, right) => {
    if (left.evidence.manifest !== right.evidence.manifest) return left.evidence.manifest.localeCompare(right.evidence.manifest);
    if (left.evidence.line !== right.evidence.line) return left.evidence.line - right.evidence.line;
    return order[left.severity] - order[right.severity];
  });
}

function sortAnalysed(files: AnalysedFile[]): AnalysedFile[] {
  const seen = new Set<string>();
  return files
    .filter((file) => {
      const key = `${file.kind}:${file.manifest}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((left, right) => left.manifest.localeCompare(right.manifest));
}

function sortSkipped(files: SkippedFile[]): SkippedFile[] {
  const seen = new Set<string>();
  return files
    .filter((file) => {
      const key = `${file.manifest}:${file.reason}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((left, right) => left.manifest.localeCompare(right.manifest));
}

export { isComposeFile };
