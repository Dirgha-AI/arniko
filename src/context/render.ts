/**
 * Printing a topology.
 *
 * Every line that makes a claim carries the `manifest:line` it came from, in the
 * same position each time, so a reader who doubts a conclusion knows where to
 * look. The factor is printed with its label and never alone, because a bare
 * number is what the contract forbids.
 */

import { EXPOSURE_SCALE } from './exposure.js';
import type { ContextRisk, DeploymentTopology, Evidence, FindingExposure } from './types.js';

export interface RenderOptions {
  /** The directory the topology describes, printed in the header only. */
  root: string;
  /** Findings whose exposure was resolved, when the caller passed some. */
  findings?: FindingExposure[];
}

export function renderTopologyText(topology: DeploymentTopology, options: RenderOptions): string {
  const lines: string[] = [];
  lines.push(`Deployment context for ${options.root}`);
  lines.push(
    `${count(topology.analysed.length, 'file')} analysed, ${count(topology.services.length, 'service')} measured, ` +
      `${count(topology.buildFiles.length, 'Dockerfile')} read.`
  );
  lines.push('');

  if (topology.services.length === 0) {
    lines.push('No service was found. Nothing in this tree says how any code is deployed.');
    lines.push('');
  } else {
    lines.push(...serviceTable(topology));
    lines.push('');
    for (const service of topology.services) {
      lines.push(...serviceDetail(service));
      lines.push('');
    }
  }

  if (topology.buildFiles.length > 0) {
    lines.push('Images');
    for (const buildFile of topology.buildFiles) {
      const user = buildFile.user
        ? `user ${buildFile.user.value}${buildFile.user.root ? ' (root)' : ''}`
        : 'no USER instruction';
      const ports = buildFile.exposedPorts.length > 0
        ? `exposes ${buildFile.exposedPorts.map((entry) => entry.port).join(', ')}`
        : 'exposes no port';
      lines.push(`  ${buildFile.manifest}  from ${buildFile.baseImage ?? 'unknown'}  ${user}  ${ports}`);
      if (buildFile.serviceIds.length > 0) {
        lines.push(`    builds ${buildFile.serviceIds.join(', ')}`);
      }
      for (const port of buildFile.exposedPorts) {
        lines.push(
          `    ${buildFile.manifest}:${port.line}  EXPOSE ${port.port}  documents the port; it publishes nothing, so this is not a network exposure`
        );
      }
      for (const risk of buildFile.risks) {
        lines.push(`    ${riskLine(risk)}`);
      }
    }
    lines.push('');
  }

  if (options.findings && options.findings.length > 0) {
    lines.push('Findings');
    for (const finding of options.findings) {
      const where = finding.line === undefined ? finding.file : `${finding.file}:${finding.line}`;
      const owner = finding.service ?? 'no service claims this file';
      lines.push(
        `  ${where} → ${owner}  exposure ${finding.factor.value.toFixed(2)} ${finding.factor.label}` +
          (finding.factor.provenance.manifests.length > 0
            ? `  (${finding.factor.provenance.manifests.join(', ')})`
            : '')
      );
    }
    lines.push('');
  }

  if (topology.skipped.length > 0) {
    lines.push('Not analysed');
    for (const skipped of topology.skipped) {
      lines.push(`  ${skipped.manifest}  ${skipped.reason}`);
    }
    lines.push('');
  }

  if (topology.warnings.length > 0) {
    lines.push('Notes');
    for (const warning of topology.warnings) lines.push(`  ${warning}`);
    lines.push('');
  }

  lines.push(
    `Exposure scale: ${EXPOSURE_SCALE.internetFacing.toFixed(2)} internet-facing, ` +
      `${EXPOSURE_SCALE.internalAuthenticated.toFixed(2)} internal and authenticated, ` +
      `${EXPOSURE_SCALE.internalNoAuthBoundary.toFixed(2)} internal with no auth boundary, ` +
      `${EXPOSURE_SCALE.deployedNotReachable.toFixed(2)} deployed and reachable from nowhere, ` +
      `${EXPOSURE_SCALE.unknown.toFixed(2)} unknown (never 0, so uncertainty never reads as safe).`
  );

  return `${lines.join('\n')}\n`;
}

export function topologyToJson(topology: DeploymentTopology, findings?: FindingExposure[]): string {
  const document = findings && findings.length > 0 ? { ...topology, findings } : topology;
  return `${JSON.stringify(document, null, 2)}\n`;
}

function serviceTable(topology: DeploymentTopology): string[] {
  const rows = topology.services.map((service) => ({
    name: service.name,
    kind: service.workloadKind,
    reach: reachabilityText(service.reachability),
    factor: service.exposure.value.toFixed(2),
    code: service.code ? (service.code.path === '' ? '.' : service.code.path) : '—',
  }));
  const width = {
    name: Math.max('SERVICE'.length, ...rows.map((row) => row.name.length)),
    kind: Math.max('KIND'.length, ...rows.map((row) => row.kind.length)),
    reach: Math.max('REACHABILITY'.length, ...rows.map((row) => row.reach.length)),
  };
  const header =
    `  ${pad('SERVICE', width.name)}  ${pad('KIND', width.kind)}  ${pad('REACHABILITY', width.reach)}  EXPOSURE  CODE`;
  const lines = ['Services', header, ...rows.map((row) =>
    `  ${pad(row.name, width.name)}  ${pad(row.kind, width.kind)}  ${pad(row.reach, width.reach)}  ${row.factor.padEnd(8)}  ${row.code}`
  )];
  return lines;
}

function serviceDetail(service: DeploymentTopology['services'][number]): string[] {
  const lines: string[] = [];
  lines.push(`${service.id} — ${service.exposure.label} (${service.exposure.value.toFixed(2)})`);
  lines.push(`  ${service.exposure.provenance.note}`);

  const internet = service.paths.filter((path) => path.to === 'internet');
  const ambient = service.paths.filter((path) => path.to === 'cluster');
  for (const path of [...internet, ...ambient]) {
    lines.push(`  route: ${path.summary}`);
    for (const evidence of path.evidence) lines.push(`    ${evidenceLine(evidence)}`);
  }
  if (service.paths.length === 0) {
    lines.push('  route: none — no Service selects this workload and no port is published.');
  }

  if (service.auth.length > 0) {
    lines.push('  authentication:');
    for (const entry of service.auth) {
      lines.push(`    ${evidenceLine(entry.evidence)}  [${entry.strength}]`);
    }
  }

  if (service.code && service.code.entryPoints.length > 0) {
    lines.push(`  entry points: ${service.code.entryPoints.join(', ')}`);
  }

  if (service.mesh.length > 0) {
    lines.push('  mesh:');
    for (const evidence of service.mesh) lines.push(`    ${evidenceLine(evidence)}`);
  }

  lines.push(
    `  code: ${
      service.code
        ? `${service.code.path === '' ? '.' : service.code.path} (${service.code.reason})`
        : `unknown — no image repository, directory or mapping names this service`
    }`
  );

  if (service.risks.length > 0) {
    lines.push('  privilege and secrets:');
    for (const risk of service.risks) lines.push(`    ${riskLine(risk)}`);
  }

  return lines;
}

function riskLine(risk: ContextRisk): string {
  const evidence = risk.evidence;
  return (
    `${evidence.manifest}:${evidence.line}  ${risk.severity}  ${risk.kind}  ` +
    `${evidence.field}=${evidence.value} — ${evidence.note}`
  );
}

function evidenceLine(evidence: Evidence): string {
  return `${evidence.manifest}:${evidence.line}  ${evidence.field} = ${evidence.value} — ${evidence.note}`;
}

function reachabilityText(reachability: string): string {
  if (reachability === 'internet') return 'internet-facing';
  if (reachability === 'cluster') return 'cluster-only';
  if (reachability === 'none') return 'not reachable';
  return 'unknown';
}

function pad(value: string, width: number): string {
  return value.padEnd(width);
}

function count(value: number, noun: string): string {
  return `${value} ${noun}${value === 1 ? '' : noun.endsWith('s') ? 'es' : 's'}`;
}
