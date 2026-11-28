/**
 * Kubernetes manifests to reachability.
 *
 * The rules this module applies, and the field each one rests on:
 *
 * - A Service of type `LoadBalancer` asks the cloud for an address reachable
 *   from the internet; `NodePort` opens a port on every node. Either one makes
 *   the workloads it selects internet-facing.
 * - A `ClusterIP` Service is reachable from inside the cluster only. A Service
 *   with no selector (manual Endpoints) reaches nothing this tool can name.
 * - An Ingress routes external HTTP traffic through an ingress controller, so its
 *   backends are internet-facing unless the ingress class or the ALB scheme says
 *   the controller is internal.
 * - `hostNetwork` and a container `hostPort` publish on the node's own
 *   interfaces, which the manifest cannot prove are unroutable from outside.
 * - Privilege is read from securityContext, host namespaces, hostPath volumes,
 *   capabilities and environment variables taken from Secrets.
 *
 * Everything else in a document (liveness probes, resource limits, replica
 * counts) is ignored: it says nothing about exposure.
 */

import type {
  AnalysedFile,
  AuthEvidence,
  ContextRisk,
  Evidence,
  ExposurePath,
  Reachability,
  ServiceRecord,
  SkippedFile,
} from './types.js';
import { render, YamlSource } from './yaml.js';

/** Controller kinds whose pod template is the thing that runs. */
const WORKLOAD_KINDS = new Set([
  'Deployment',
  'StatefulSet',
  'DaemonSet',
  'ReplicaSet',
  'ReplicationController',
  'Job',
  'CronJob',
  'Pod',
]);

/** Path to the pod spec inside each workload kind. */
function podSpecPath(kind: string): Array<string | number> {
  if (kind === 'Pod') return ['spec'];
  if (kind === 'CronJob') return ['spec', 'jobTemplate', 'spec', 'template', 'spec'];
  return ['spec', 'template', 'spec'];
}

/** Path to the labels the pods carry, which is what a Service selector matches. */
function podLabelsPath(kind: string): Array<string | number> {
  if (kind === 'Pod') return ['metadata', 'labels'];
  return ['spec', 'template', 'metadata', 'labels'];
}

const CREDENTIAL_KEY =
  /(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|credential|(^|_)auth(_|$))/i;

const AUTH_SIDECAR =
  /(oauth2-proxy|oauth2_proxy|authelia|pomerium|keycloak-gatekeeper|kube-rbac-proxy|oauth-proxy)/i;

const SENSITIVE_HOST_PATHS = ['/var/run/docker.sock', '/etc', '/var/run', '/proc', '/sys', '/root', '/home', '/boot'];

export interface KubernetesParseResult {
  records: ServiceRecord[];
  analysed: AnalysedFile[];
  skipped: SkippedFile[];
  warnings: string[];
}

interface Meta {
  manifest: string;
  kind: string;
  kindLine: number;
  apiVersion: string;
  name: string;
  nameLine: number;
  namespace: string;
}

interface Doc {
  source: YamlSource;
  doc: Parameters<YamlSource['at']>[0];
  meta: Meta;
}

interface Workload extends Doc {
  labels: Record<string, string>;
  labelsLine: number;
  paths: ExposurePath[];
  risks: ContextRisk[];
  auth: AuthEvidence[];
  mesh: Evidence[];
  images: string[];
  /** Ports the workload serves: its container ports and what its Services target. */
  ports: number[];
  /** Container port names, so a Service's named targetPort resolves. */
  portNames: Map<string, number>;
}

interface ServiceDoc extends Doc {
  selector: Record<string, string>;
  selectorLine: number;
  /** `spec.ports[].targetPort`, falling back to `port`: the port the pod serves. */
  targetPorts: Array<string | number>;
  exposure: { reachability: Reachability; paths: ExposurePath[]; note: string | null };
}

interface IngressDoc extends Doc {
  backends: Array<{ name: string; line: number }>;
  reachability: 'internet' | 'cluster';
  path: Omit<ExposurePath, 'evidence'>;
  evidence: Evidence[];
  auth: AuthEvidence[];
}

export function parseKubernetes(files: Array<{ manifest: string; text: string }>): KubernetesParseResult {
  const analysed: AnalysedFile[] = [];
  const skipped: SkippedFile[] = [];
  const warnings: string[] = [];
  const docs: Doc[] = [];

  for (const file of files) {
    const source = new YamlSource(file.manifest, file.text);
    if (source.error) {
      skipped.push({ manifest: file.manifest, reason: `not valid YAML: ${source.error}` });
      continue;
    }
    let used = 0;
    for (const doc of source.documents) {
      const syntax = source.errors(doc);
      if (syntax.length > 0) {
        skipped.push({ manifest: file.manifest, reason: `YAML syntax error: ${syntax[0]}` });
        continue;
      }
      const kind = source.string(doc, ['kind']);
      const apiVersion = source.string(doc, ['apiVersion']);
      if (!kind || !apiVersion) continue;
      const name = source.string(doc, ['metadata', 'name']);
      if (!name) continue;
      const namespace = source.string(doc, ['metadata', 'namespace']);
      docs.push({
        source,
        doc,
        meta: {
          manifest: file.manifest,
          kind: String(kind.value),
          kindLine: kind.line,
          apiVersion: String(apiVersion.value),
          name: String(name.value),
          nameLine: name.line,
          namespace: typeof namespace?.value === 'string' ? namespace.value : 'default',
        },
      });
      used += 1;
    }
    if (used > 0) analysed.push({ manifest: file.manifest, kind: 'kubernetes' });
  }

  if (docs.length === 0) return { records: [], analysed, skipped, warnings };

  const mesh = meshContext(docs);
  const services = docs.filter((doc) => doc.meta.kind === 'Service').map((doc) => readService(doc));
  const workloads = docs.filter((doc) => WORKLOAD_KINDS.has(doc.meta.kind)).map((doc) => readWorkload(doc));
  const ingresses = docs.filter((doc) => doc.meta.kind === 'Ingress').map((doc) => readIngress(doc));
  const restrictions = networkPolicyNotes(docs);

  for (const service of services) {
    if (Object.keys(service.selector).length === 0) {
      warnings.push(
        `Service ${service.meta.namespace}/${service.meta.name} has no selector, so its endpoints are not in the manifests and no workload was attributed to it.`
      );
    }
  }

  for (const workload of workloads) {
    const selected = services.filter((service) => selects(service, workload));
    for (const service of selected) {
      for (const path of service.exposure.paths) {
        workload.paths.push(withSelector(path, service, workload));
      }
      // A pod may declare no ports at all and still serve 8080, because the
      // Service targets it: port-level mTLS is about the pod's port.
      for (const target of service.targetPorts) {
        const resolved = typeof target === 'number' ? target : workload.portNames.get(target);
        if (resolved !== undefined) workload.ports.push(resolved);
      }
    }
    const meshEvidence = mesh.for(workload);
    workload.auth.push(...meshEvidence.auth);
    workload.mesh.push(...meshEvidence.mesh);

    for (const ingress of ingresses) {
      const routed = ingress.backends.some((backend) =>
        services.some(
          (service) =>
            service.meta.name === backend.name &&
            // An Ingress backend names a Service in the Ingress's own namespace,
            // and the Service has to select this workload.
            service.meta.namespace === ingress.meta.namespace &&
            service.meta.namespace === workload.meta.namespace &&
            selects(service, workload)
        )
      );
      if (!routed) continue;
      workload.paths.push({ ...ingress.path, evidence: [...ingress.evidence] });
      workload.auth.push(...ingress.auth);
    }

    for (const restriction of restrictions) {
      if (!restriction.selects(workload)) continue;
      for (const path of workload.paths) {
        if (path.to !== 'cluster') continue;
        path.evidence.push(restriction.evidence);
        path.summary = `${path.summary} ${restriction.summary}`;
      }
    }
  }

  const records = workloads.map((workload) => {
    const reachability = strongest(workload.paths);
    return {
      id: `${workload.meta.namespace}/${workload.meta.name}`,
      source: 'kubernetes' as const,
      name: workload.meta.name,
      workloadKind: workload.meta.kind,
      images: unique(workload.images),
      ports: [...new Set(workload.ports)].sort((left, right) => left - right),
      reachability,
      paths: sortPaths(workload.paths),
      risks: workload.risks,
      auth: dedupeAuth(workload.auth),
      mesh: workload.mesh,
    };
  });

  if (records.length === 0) {
    warnings.push('Kubernetes manifests were read but none of them defines a workload, so no service was measured.');
  }

  return { records, analysed, skipped, warnings };
}

// --- workloads -------------------------------------------------------------

function readWorkload(doc: Doc): Workload {
  const podPath = podSpecPath(doc.meta.kind);
  const labels = readMap(doc.source, doc.doc, podLabelsPath(doc.meta.kind));
  const workload: Workload = {
    ...doc,
    labels: labels.values,
    labelsLine: labels.line,
    paths: [],
    risks: [],
    auth: [],
    mesh: [],
    images: [],
    ports: [],
    portNames: new Map(),
  };

  const hostNetwork = doc.source.boolean(doc.doc, [...podPath, 'hostNetwork']);
  if (hostNetwork?.value === true) {
    workload.risks.push({
      kind: 'host-network',
      class: 'privilege',
      severity: 'medium',
      evidence: {
        manifest: doc.meta.manifest,
        line: hostNetwork.line,
        field: [...podPath, 'hostNetwork'].join('.'),
        value: 'true',
        note: 'The pod shares the node network namespace, so its listening ports bound on the node’s interfaces.',
        basis: 'inferred',
      },
    });
    workload.paths.push({
      to: 'internet',
      summary: `hostNetwork on ${doc.meta.kind} "${doc.meta.name}" binds the container's ports on the node's interfaces.`,
      evidence: [
        {
          manifest: doc.meta.manifest,
          line: hostNetwork.line,
          field: [...podPath, 'hostNetwork'].join('.'),
          value: 'true',
          note: 'A listening socket in this pod is reachable on every interface of the node; whether the node is internet-routable is not in the manifest.',
          basis: 'inferred',
        },
      ],
    });
  }

  for (const namespaceField of ['hostPID', 'hostIPC'] as const) {
    const flag = doc.source.boolean(doc.doc, [...podPath, namespaceField]);
    if (flag?.value !== true) continue;
    workload.risks.push({
      kind: namespaceField === 'hostPID' ? 'host-pid' : 'host-ipc',
      class: 'privilege',
      severity: 'high',
      evidence: {
        manifest: doc.meta.manifest,
        line: flag.line,
        field: [...podPath, namespaceField].join('.'),
        value: 'true',
        note:
          namespaceField === 'hostPID'
            ? 'The pod can see and signal every process on the node.'
            : 'The pod shares the node’s IPC namespace with every other process on it.',
        basis: 'direct',
      },
    });
  }

  const volumeCount = doc.source.length(doc.doc, [...podPath, 'volumes']);
  for (let volumeIndex = 0; volumeIndex < volumeCount; volumeIndex += 1) {
    const volume = doc.source.string(doc.doc, [...podPath, 'volumes', volumeIndex, 'name']);
    const hostPath = doc.source.string(doc.doc, [...podPath, 'volumes', volumeIndex, 'hostPath', 'path']);
    const path = hostPath?.value;
    if (typeof path !== 'string' || path.length === 0 || !hostPath) continue;
    const sensitive = SENSITIVE_HOST_PATHS.some(
      (prefix) => path === prefix || path.startsWith(`${prefix}/`)
    );
    workload.risks.push({
      kind: 'host-path-mounted',
      class: 'privilege',
      severity: sensitive ? 'high' : 'medium',
      evidence: {
        manifest: doc.meta.manifest,
        line: hostPath.line,
        field: [...podPath, 'volumes', volumeIndex, 'hostPath', 'path'].join('.'),
        value: path,
        note: sensitive
          ? `Volume "${String(volume?.value)}" mounts a sensitive host path into the pod, so the container can read or change it.`
          : `Volume "${String(volume?.value)}" mounts a host path into the pod, coupling the container to the node's filesystem.`,
        basis: 'direct',
      },
    });
  }

  const containers = gatherContainers(doc, podPath, workload);
  const podSecurity = doc.source.at(doc.doc, [...podPath, 'securityContext']);

  let nonRootStated = false;
  if (podSecurity && typeof podSecurity.value === 'object' && podSecurity.value !== null) {
    const context = podSecurity.value as Record<string, unknown>;
    if (context['runAsNonRoot'] === true) nonRootStated = true;
    if (typeof context['runAsUser'] === 'number' && context['runAsUser'] > 0) nonRootStated = true;
  }
  if (
    containers.some((container) =>
      container.security.some(
        (entry) =>
          entry.key === 'runAsNonRoot' && entry.value === true
      ) || container.security.some((entry) => entry.key === 'runAsUser' && typeof entry.value === 'number' && entry.value > 0)
    )
  ) {
    nonRootStated = true;
  }

  if (!nonRootStated && containers.length > 0) {
    const first = containers[0] as Container | undefined;
    workload.risks.push({
      kind: 'root-user',
      class: 'privilege',
      severity: 'low',
      evidence: {
        manifest: doc.meta.manifest,
        line: first?.imageLine ?? doc.meta.kindLine,
        field: `${podPath.join('.')}.securityContext`,
        value: 'no runAsNonRoot and no non-zero runAsUser',
        note: 'Nothing in this manifest stops the container running as the image’s user, which is commonly root.',
        basis: 'inferred',
      },
    });
  }

  return workload;
}

interface SecurityEntry {
  key: string;
  value: unknown;
  line: number;
}

interface Container {
  name: string;
  image: string | null;
  imageLine: number;
  security: SecurityEntry[];
}

function gatherContainers(doc: Doc, podPath: Array<string | number>, workload: Workload): Container[] {
  const containers: Container[] = [];
  for (const listName of ['containers', 'initContainers'] as const) {
    const count = doc.source.length(doc.doc, [...podPath, listName]);
    for (let index = 0; index < count; index += 1) {
      const base = [...podPath, listName, index];
      const name = doc.source.string(doc.doc, [...base, 'name']);
      const image = doc.source.string(doc.doc, [...base, 'image']);
      const container: Container = {
        name: typeof name?.value === 'string' ? name.value : `${listName}[${index}]`,
        image: typeof image?.value === 'string' ? image.value : null,
        imageLine: image?.line ?? doc.meta.kindLine,
        security: doc.source.entries(doc.doc, [...base, 'securityContext']).map((entry) => ({
          key: entry.key,
          value: entry.value,
          line: entry.line,
        })),
      };
      if (container.image) workload.images.push(container.image);
      workload.risks.push(...containerRisks(doc, base, container));

      if (container.image && AUTH_SIDECAR.test(container.image)) {
        workload.auth.push({
          strength: 'user',
          evidence: {
            manifest: doc.meta.manifest,
            line: container.imageLine,
            field: `${base.join('.')}.image`,
            value: container.image,
            note: `Container "${container.name}" is an authentication proxy in front of the workload.`,
            basis: 'direct',
          },
        });
      }

      const portCount = doc.source.length(doc.doc, [...base, 'ports']);
      for (let portIndex = 0; portIndex < portCount; portIndex += 1) {
        const containerPort = doc.source.at(doc.doc, [...base, 'ports', portIndex, 'containerPort']);
        if (typeof containerPort?.value === 'number') {
          workload.ports.push(containerPort.value);
          const portName = doc.source.string(doc.doc, [...base, 'ports', portIndex, 'name']);
          if (typeof portName?.value === 'string') workload.portNames.set(portName.value, containerPort.value);
        }
        const hostPort = doc.source.at(doc.doc, [...base, 'ports', portIndex, 'hostPort']);
        const value = typeof hostPort?.value === 'number' || typeof hostPort?.value === 'string' ? String(hostPort.value) : null;
        if (!hostPort || value === null || value === '0') continue;
        workload.paths.push({
          to: 'internet',
          summary: `${doc.meta.kind} "${doc.meta.name}" publishes hostPort ${value} on the node.`,
          evidence: [
            {
              manifest: doc.meta.manifest,
              line: hostPort.line,
              field: [...base, 'ports', portIndex, 'hostPort'].join('.'),
              value,
              note: 'The kubelet forwards this port on the node’s own interfaces; whether the node is internet-routable is not in the manifest.',
              basis: 'inferred',
            },
          ],
        });
      }

      containers.push(container);
    }
  }

  const envContainers = doc.source.length(doc.doc, [...podPath, 'containers']);
  for (let index = 0; index < envContainers; index += 1) {
    workload.risks.push(...envRisks(doc, [...podPath, 'containers', index]));
  }

  return containers;
}

function containerRisks(doc: Doc, base: Array<string | number>, container: Container): ContextRisk[] {
  const risks: ContextRisk[] = [];
  const evidence = (key: string, entry: SecurityEntry, note: string): Evidence => ({
    manifest: doc.meta.manifest,
    line: entry.line,
    field: [...base, 'securityContext', key].join('.'),
    value: render(entry.value),
    note,
    basis: 'direct',
  });

  for (const entry of container.security) {
    if (entry.key === 'privileged' && entry.value === true) {
      risks.push({
        kind: 'privileged',
        class: 'privilege',
        severity: 'high',
        evidence: evidence(
          entry.key,
          entry,
          `Container "${container.name}" runs privileged: it has every capability and access to the node's devices.`
        ),
      });
    }
    if (entry.key === 'allowPrivilegeEscalation' && entry.value === true) {
      risks.push({
        kind: 'privilege-escalation-allowed',
        class: 'privilege',
        severity: 'medium',
        evidence: evidence(
          entry.key,
          entry,
          `Container "${container.name}" may gain more privilege than its parent process (setuid binaries, capabilities).`
        ),
      });
    }
    if (entry.key === 'runAsNonRoot' && entry.value === false) {
      risks.push({
        kind: 'root-user',
        class: 'privilege',
        severity: 'medium',
        evidence: evidence(entry.key, entry, `Container "${container.name}" states runAsNonRoot: false, so it can run as root.`),
      });
    }
    if (entry.key === 'runAsUser' && entry.value === 0) {
      risks.push({
        kind: 'root-user',
        class: 'privilege',
        severity: 'medium',
        evidence: evidence(entry.key, entry, `Container "${container.name}" runs as uid 0 (root).`),
      });
    }
    if (entry.key === 'capabilities') {
      const added = (entry.value as { add?: unknown } | null)?.add;
      if (Array.isArray(added) && added.length > 0) {
        const dangerous = added.some((capability) => /^(ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH)$/i.test(String(capability)));
        risks.push({
          kind: 'capability-added',
          class: 'privilege',
          severity: dangerous ? 'high' : 'medium',
          evidence: evidence(
            entry.key,
            entry,
            dangerous
              ? `Container "${container.name}" adds capabilities that break container isolation: ${added.join(', ')}.`
              : `Container "${container.name}" adds capabilities beyond the default set: ${added.join(', ')}.`
          ),
        });
      }
    }
  }
  return risks;
}

function envRisks(doc: Doc, containerPath: Array<string | number>): ContextRisk[] {
  const risks: ContextRisk[] = [];
  const count = doc.source.length(doc.doc, [...containerPath, 'env']);
  for (let index = 0; index < count; index += 1) {
    const name = doc.source.string(doc.doc, [...containerPath, 'env', index, 'name']);
    const secretRef = doc.source.string(doc.doc, [...containerPath, 'env', index, 'valueFrom', 'secretKeyRef', 'name']);
    if (secretRef) {
      risks.push({
        kind: 'secret-in-env',
        class: 'secret',
        severity: 'medium',
        evidence: {
          manifest: doc.meta.manifest,
          line: secretRef.line,
          field: [...containerPath, 'env', index, 'valueFrom', 'secretKeyRef'].join('.'),
          value: `${render(name?.value)} from Secret "${secretRef.value}"`,
          note: 'The Secret value is placed in the process environment, where a crash dump, a child process or /proc can read it.',
          basis: 'direct',
        },
      });
      continue;
    }
    const literal = doc.source.string(doc.doc, [...containerPath, 'env', index, 'value']);
    const key = typeof name?.value === 'string' ? name.value : '';
    if (!literal || typeof literal.value !== 'string' || !CREDENTIAL_KEY.test(key)) continue;
    const interpolated = literal.value.startsWith('${');
    risks.push({
      kind: 'credential-in-manifest',
      class: 'secret',
      severity: interpolated ? 'low' : 'high',
      evidence: {
        manifest: doc.meta.manifest,
        line: literal.line,
        field: [...containerPath, 'env', index, 'value'].join('.'),
        value: `<redacted, ${literal.value.length} characters>`,
        note: interpolated
          ? 'The value is substituted at deploy time, and any default written after the placeholder is redacted here because it is a working credential.'
          : 'A credential is written into the manifest itself, so it is in version control and in every copy of this file.',
        basis: 'direct',
      },
    });
  }

  const fromCount = doc.source.length(doc.doc, [...containerPath, 'envFrom']);
  for (let index = 0; index < fromCount; index += 1) {
    const secret = doc.source.string(doc.doc, [...containerPath, 'envFrom', index, 'secretRef', 'name']);
    if (!secret) continue;
    risks.push({
      kind: 'secret-in-env',
      class: 'secret',
      severity: 'medium',
      evidence: {
        manifest: doc.meta.manifest,
        line: secret.line,
        field: [...containerPath, 'envFrom', index, 'secretRef', 'name'].join('.'),
        value: `Secret "${secret.value}"`,
        note: 'Every key of this Secret becomes an environment variable, which widens what a process listing or crash dump reveals.',
        basis: 'direct',
      },
    });
  }
  return risks;
}

// --- services --------------------------------------------------------------

function readService(doc: Doc): ServiceDoc {
  const selector = readMap(doc.source, doc.doc, ['spec', 'selector']);
  const type = doc.source.string(doc.doc, ['spec', 'type']);
  const serviceType = typeof type?.value === 'string' ? type.value : 'ClusterIP';
  const specLine = doc.source.at(doc.doc, ['spec'])?.line ?? doc.meta.kindLine;
  const typeLine = type?.line ?? specLine;
  const paths: ExposurePath[] = [];
  let note: string | null = null;

  const externalIps = doc.source.at(doc.doc, ['spec', 'externalIPs']);
  const sourceRanges = doc.source.at(doc.doc, ['spec', 'loadBalancerSourceRanges']);
  const restricted =
    Array.isArray(sourceRanges?.value) && sourceRanges.value.length > 0
      ? sourceRanges
      : null;

  const publish = (kind: 'LoadBalancer' | 'NodePort' | 'externalIPs', line: number, field: string, value: string, detail: string) => {
    const evidence: Evidence[] = [
      {
        manifest: doc.meta.manifest,
        line,
        field,
        value,
        note: detail,
        basis: 'direct',
      },
    ];
    if (restricted) {
      evidence.push({
        manifest: doc.meta.manifest,
        line: restricted.line,
        field: 'spec.loadBalancerSourceRanges',
        value: render(restricted.value),
        note: 'Traffic is restricted to these source ranges, which narrows who can reach it but does not remove the internet-facing address.',
        basis: 'direct',
      });
    }
    paths.push({
      to: 'internet',
      summary: `Service "${doc.meta.name}" (${kind})${restricted ? ' restricted by loadBalancerSourceRanges' : ''}`,
      evidence,
    });
  };

  if (serviceType === 'LoadBalancer') {
    publish(
      'LoadBalancer',
      typeLine,
      'spec.type',
      'LoadBalancer',
      'A LoadBalancer Service asks the cloud for an address that resolves from the internet.'
    );
  } else if (serviceType === 'NodePort') {
    publish(
      'NodePort',
      typeLine,
      'spec.type',
      'NodePort',
      'A NodePort Service opens this port on every node; a node with a public address makes it internet-reachable, which the manifest cannot rule out.'
    );
  } else if (serviceType === 'ExternalName') {
    note = `Service "${doc.meta.name}" of type ExternalName is a DNS alias to ${render(
      doc.source.string(doc.doc, ['spec', 'externalName'])?.value
    )}; it exposes no workload.`;
  } else if (serviceType === 'ClusterIP') {
    paths.push({
      to: 'cluster',
      summary: `Service "${doc.meta.name}" (ClusterIP)`,
      evidence: [
        {
          manifest: doc.meta.manifest,
          line: typeLine,
          field: 'spec.type',
          value: 'ClusterIP',
          note: 'A ClusterIP Service is allocated a cluster-internal address and is not published outside the cluster.',
          basis: 'direct',
        },
      ],
    });
  } else {
    note = `Service "${doc.meta.name}" has type "${serviceType}", which this analysis does not model, so its exposure is unknown.`;
  }

  if (Array.isArray(externalIps?.value) && externalIps.value.length > 0) {
    publish(
      'externalIPs',
      externalIps.line,
      'spec.externalIPs',
      render(externalIps.value),
      'External IPs route traffic to this Service on addresses the cluster does not own, so it is reachable wherever those addresses are.'
    );
  }

  const reachability: Reachability = note
    ? 'unknown'
    : paths.some((path) => path.to === 'internet')
      ? 'internet'
      : 'cluster';

  const targetPorts: Array<string | number> = [];
  const portCount = doc.source.length(doc.doc, ['spec', 'ports']);
  for (let index = 0; index < portCount; index += 1) {
    const target = doc.source.string(doc.doc, ['spec', 'ports', index, 'targetPort']);
    const port = doc.source.string(doc.doc, ['spec', 'ports', index, 'port']);
    const chosen = target ?? port;
    if (!chosen) continue;
    targetPorts.push(/^\d+$/.test(String(chosen.value)) ? Number(chosen.value) : String(chosen.value));
  }

  return {
    ...doc,
    selector: selector.values,
    selectorLine: selector.line,
    targetPorts,
    exposure: { reachability, paths, note },
  };
}

function selects(service: ServiceDoc, workload: Workload): boolean {
  const entries = Object.entries(service.selector);
  if (entries.length === 0) return false;
  if (service.meta.namespace !== workload.meta.namespace) return false;
  return entries.every(([key, value]) => workload.labels[key] === value);
}

function withSelector(path: ExposurePath, service: ServiceDoc, workload: Workload): ExposurePath {
  if (Object.keys(service.selector).length === 0) return path;
  return {
    ...path,
    evidence: [
      ...path.evidence,
      {
        manifest: service.meta.manifest,
        line: service.selectorLine,
        field: 'spec.selector',
        value: Object.entries(service.selector)
          .map(([key, value]) => `${key}=${value}`)
          .join(','),
        note: `This selector matches the pod labels of ${workload.meta.kind} "${workload.meta.name}", so the Service routes to it.`,
        basis: 'direct',
      },
    ],
  };
}

// --- ingress ---------------------------------------------------------------

function readIngress(doc: Doc): IngressDoc {
  const className = doc.source.string(doc.doc, ['spec', 'ingressClassName']);
  const annotations = doc.source.entries(doc.doc, ['metadata', 'annotations']);
  const annotation = (predicate: (key: string) => boolean) => annotations.find((entry) => predicate(entry.key));

  const classAnnotation = annotation((key) => key === 'kubernetes.io/ingress.class');
  const declaredClass = String(className?.value ?? classAnnotation?.value ?? '');
  const albScheme = annotation((key) => key === 'alb.ingress.kubernetes.io/scheme');
  const internal =
    /internal/i.test(declaredClass) || String(albScheme?.value ?? '').toLowerCase() === 'internal';

  const evidence: Evidence[] = [];
  if (className) {
    evidence.push({
      manifest: doc.meta.manifest,
      line: className.line,
      field: 'spec.ingressClassName',
      value: String(className.value),
      note: internal
        ? 'The ingress class is an internal one, so the controller does not publish a public address.'
        : 'The ingress controller for this class publishes an address outside the cluster.',
      basis: 'direct',
    });
  }
  if (albScheme) {
    evidence.push({
      manifest: doc.meta.manifest,
      line: albScheme.line,
      field: 'metadata.annotations.alb.ingress.k8s.io/scheme',
      value: String(albScheme.value),
      note: internal ? 'The ALB scheme is internal.' : 'The ALB scheme is internet-facing.',
      basis: 'direct',
    });
  }

  const ruleCount = doc.source.length(doc.doc, ['spec', 'rules']);
  const hosts: string[] = [];
  const backends: Array<{ name: string; line: number }> = [];
  for (let ruleIndex = 0; ruleIndex < ruleCount; ruleIndex += 1) {
    const host = doc.source.string(doc.doc, ['spec', 'rules', ruleIndex, 'host']);
    if (host) hosts.push(String(host.value));
    const pathCount = doc.source.length(doc.doc, ['spec', 'rules', ruleIndex, 'http', 'paths']);
    for (let pathIndex = 0; pathIndex < pathCount; pathIndex += 1) {
      const route = doc.source.string(doc.doc, ['spec', 'rules', ruleIndex, 'http', 'paths', pathIndex, 'path']);
      const backend =
        doc.source.string(doc.doc, ['spec', 'rules', ruleIndex, 'http', 'paths', pathIndex, 'backend', 'service', 'name']) ??
        doc.source.string(doc.doc, ['spec', 'rules', ruleIndex, 'http', 'paths', pathIndex, 'backend', 'serviceName']);
      if (!backend || typeof backend.value !== 'string') continue;
      backends.push({ name: backend.value, line: backend.line });
      evidence.push({
        manifest: doc.meta.manifest,
        line: backend.line,
        field: 'spec.rules[].http.paths[].backend.service.name',
        value: `${host ? String(host.value) : '*'}${route ? String(route.value) : ''} → ${backend.value}`,
        note: 'The ingress controller routes this host and path to the named Service.',
        basis: 'direct',
      });
    }
  }

  // An Ingress may route everything through a default backend instead of rules.
  // That backend is as public as a rule, so it is read as one.
  const defaultBackend =
    doc.source.string(doc.doc, ['spec', 'defaultBackend', 'service', 'name']) ??
    doc.source.string(doc.doc, ['spec', 'defaultBackend', 'serviceName']) ??
    doc.source.string(doc.doc, ['spec', 'backend', 'serviceName']);
  if (defaultBackend && typeof defaultBackend.value === 'string') {
    backends.push({ name: defaultBackend.value, line: defaultBackend.line });
    evidence.push({
      manifest: doc.meta.manifest,
      line: defaultBackend.line,
      field: 'spec.defaultBackend.service.name',
      value: defaultBackend.value,
      note: 'Every request the ingress controller cannot match to a rule goes to this Service, so it is reachable from the same address as the rules.',
      basis: 'direct',
    });
  }

  const whitelist = annotation(
    (key) => key.includes('whitelist-source-range') || key.includes('allowlist-source-range')
  );
  if (whitelist) {
    evidence.push({
      manifest: doc.meta.manifest,
      line: whitelist.line,
      field: `metadata.annotations.${whitelist.key}`,
      value: String(whitelist.value),
      note: 'Source addresses are restricted to these ranges; the controller still holds an external address.',
      basis: 'direct',
    });
  }

  const authAnnotations = annotations.filter(
    (entry) => /auth/i.test(entry.key) && String(entry.value ?? '').trim().length > 0
  );
  const auth: AuthEvidence[] = authAnnotations.map((entry) => ({
    strength: 'user',
    evidence: {
      manifest: doc.meta.manifest,
      line: entry.line,
      field: `metadata.annotations.${entry.key}`,
      value: String(entry.value),
      note: 'The ingress controller authenticates the caller before proxying the request to the Service.',
      basis: 'direct',
    },
  }));

  return {
    ...doc,
    backends,
    reachability: internal ? 'cluster' : 'internet',
    path: {
      to: internal ? 'cluster' : 'internet',
      summary: `Ingress "${doc.meta.name}"${hosts.length > 0 ? ` for ${hosts.join(', ')}` : ''}${internal ? ' (internal controller)' : ''}`,
    },
    evidence,
    auth,
  };
}

// --- mesh, network policy --------------------------------------------------

/**
 * What the mesh documents establish, per workload.
 *
 * Injection alone is not authentication: an Istio sidecar in the default
 * PERMISSIVE mode accepts plaintext, so plain injection is recorded as mesh
 * presence and changes no factor. Only an applicable PeerAuthentication in
 * STRICT mode is transport authentication, and only an applicable
 * AuthorizationPolicy is an authorization boundary.
 *
 * Both policies take a selector. A PeerAuthentication with a selector applies to
 * the workloads it selects and overrides the namespace-wide default for them, so
 * a STRICT policy for one app does not turn the rest of the namespace into an
 * authenticated one.
 */
interface MeshContext {
  for: (workload: Workload) => { auth: AuthEvidence[]; mesh: Evidence[] };
}

interface PolicyEntry {
  kind: 'PeerAuthentication' | 'AuthorizationPolicy';
  namespace: string;
  selector: Record<string, string>;
  /**
   * PeerAuthentication only. UNSET inherits the parent scope's mode in Istio, so
   * it is neither strict nor an override — it falls through to the namespace.
   */
  mode: 'strict' | 'permissive' | 'unset';
  /**
   * `spec.portLevelMtls` entries. A DISABLE on a port the workload serves means
   * plaintext is accepted there whatever the top-level mode says.
   */
  portModes: Array<{ port: number; mode: string; evidence: Evidence }>;
  evidence: AuthEvidence;
}

function meshContext(docs: Doc[]): MeshContext {
  const policies: PolicyEntry[] = [];

  for (const doc of docs) {
    if (doc.meta.kind === 'PeerAuthentication') {
      const mode = doc.source.string(doc.doc, ['spec', 'mtls', 'mode']);
      // A PERMISSIVE or UNSET policy is kept: a workload-scoped one overrides a
      // namespace-wide STRICT policy for the workloads it selects, and that
      // override is only visible if the looser policy is in the list.
      const declared = String(mode?.value ?? '').toUpperCase();
      const declaredMode: 'strict' | 'permissive' | 'unset' =
        declared === 'STRICT' ? 'strict' : declared === 'PERMISSIVE' ? 'permissive' : 'unset';
      policies.push({
        kind: 'PeerAuthentication',
        namespace: doc.meta.namespace,
        selector: readMap(doc.source, doc.doc, ['spec', 'selector', 'matchLabels']).values,
        mode: declaredMode,
        portModes: portLevelModes(doc),
        evidence: {
          strength: 'transport',
          evidence: {
            manifest: doc.meta.manifest,
            line: mode?.line ?? doc.meta.kindLine,
            field: 'spec.mtls.mode',
            value: String(mode?.value ?? 'unset'),
            note:
              declaredMode === 'strict'
                ? 'PeerAuthentication requires mTLS between workloads. It authenticates the calling workload, not the person behind it.'
                : declaredMode === 'permissive'
                  ? 'PeerAuthentication does not require mTLS for this workload, so plaintext from inside the cluster is still accepted.'
                  : 'PeerAuthentication states no mode for this workload, so it inherits the namespace policy rather than overriding it.',
            basis: 'direct',
          },
        },
      });
    }
    if (doc.meta.kind === 'AuthorizationPolicy') {
      const selector = readMap(doc.source, doc.doc, ['spec', 'selector', 'matchLabels']).values;
      policies.push({
        kind: 'AuthorizationPolicy',
        namespace: doc.meta.namespace,
        selector,
        mode: 'strict',
        portModes: [],
        evidence: {
          strength: 'policy',
          evidence: {
            manifest: doc.meta.manifest,
            line: doc.meta.kindLine,
            field: 'kind',
            value: 'AuthorizationPolicy',
            note: 'An AuthorizationPolicy restricts which callers may reach the workloads it selects; it is an authorization boundary, not a user login.',
            basis: 'direct',
          },
        },
      });
    }
  }

  // A namespace can switch sidecar injection on for everything in it. The
  // evidence has to point at the Namespace document, not at the workload that
  // inherits it.
  const namespaceInjection = new Map<string, Evidence>();
  for (const doc of docs) {
    if (doc.meta.kind !== 'Namespace') continue;
    const labels = doc.source.entries(doc.doc, ['metadata', 'labels']);
    const annotations = doc.source.entries(doc.doc, ['metadata', 'annotations']);
    const label = labels.find(
      (entry) =>
        (entry.key === 'istio-injection' || entry.key === 'linkerd.io/inject') && /enabled/i.test(String(entry.value))
    );
    const annotation = annotations.find(
      (entry) => entry.key === 'linkerd.io/inject' && /enabled/i.test(String(entry.value))
    );
    const found = label ?? annotation;
    if (!found) continue;
    namespaceInjection.set(doc.meta.name, {
      manifest: doc.meta.manifest,
      line: found.line,
      field: label ? `metadata.labels.${found.key}` : `metadata.annotations.${found.key}`,
      value: String(found.value),
      note: `Namespace "${doc.meta.name}" injects a mesh sidecar into its pods. That is mesh presence, not authentication: without a STRICT PeerAuthentication the sidecar accepts plaintext.`,
      basis: 'direct',
    });
  }

  const matches = (selector: Record<string, string>, workload: Workload): boolean => {
    const entries = Object.entries(selector);
    if (entries.length === 0) return true;
    return entries.every(([key, value]) => workload.labels[key] === value);
  };

  return {
    for: (workload: Workload) => {
      const inNamespace = policies.filter(
        (policy) => policy.namespace === workload.meta.namespace && matches(policy.selector, workload)
      );

      // Istio resolves a workload's mTLS mode from the most specific policy that
      // states one, then inherits from the next scope up, and applies
      // portLevelMtls the same way. So a scoped policy with no top-level mode
      // inherits the namespace STRICT, while its own port modes still apply.
      const peerAuth = inNamespace.filter((policy) => policy.kind === 'PeerAuthentication');
      const scoped = peerAuth.filter((policy) => Object.keys(policy.selector).length > 0);
      const namespaceWide = peerAuth.filter((policy) => Object.keys(policy.selector).length === 0);
      const mostSpecific = scoped.length > 0 ? scoped : namespaceWide;

      const stated = (policies: PolicyEntry[]) => policies.find((policy) => policy.mode !== 'unset');
      const modeSource = stated(mostSpecific) ?? (mostSpecific === scoped ? stated(namespaceWide) : undefined);

      // Istio applies `portLevelMtls` only when the policy carries a workload
      // selector, so a namespace-wide policy's port entries are not in effect.
      const portModes = new Map<number, { port: number; mode: string; evidence: Evidence }>();
      for (const policy of scoped) {
        for (const entry of policy.portModes) portModes.set(entry.port, entry);
      }

      const mesh: Evidence[] = [];

      // A port-level DISABLE on a port this workload serves accepts plaintext
      // there, whatever the workload's top-level mode says.
      const plaintext = [...portModes.values()].filter(
        (entry) => workload.ports.includes(entry.port) && /^(DISABLE|PERMISSIVE)$/i.test(entry.mode)
      );
      for (const entry of plaintext) {
        mesh.push({
          ...entry.evidence,
          note: `PeerAuthentication sets port ${entry.port} to ${entry.mode}, and this workload serves it, so plaintext is accepted there whatever the workload's mTLS mode.`,
        });
      }

      const authenticated = modeSource?.mode === 'strict' && plaintext.length === 0;

      const authorization = inNamespace.filter((policy) => policy.kind === 'AuthorizationPolicy');

      const inherited = namespaceInjection.get(workload.meta.namespace);
      if (inherited) mesh.push(inherited);
      const annotations = workload.source.entries(workload.doc, ['spec', 'template', 'metadata', 'annotations']);
      const inject = annotations.find(
        (entry) =>
          (entry.key === 'sidecar.istio.io/inject' || entry.key === 'linkerd.io/inject') &&
          /enabled|true/i.test(String(entry.value))
      );
      if (inject) {
        mesh.push({
          manifest: workload.meta.manifest,
          line: inject.line,
          field: `spec.template.metadata.annotations.${inject.key}`,
          value: String(inject.value),
          note: 'The pod template asks for a mesh sidecar. That is mesh presence, not authentication: enforcement comes from a STRICT PeerAuthentication.',
          basis: 'direct',
        });
      }

      return {
        auth: [...(authenticated && modeSource ? [modeSource.evidence] : []), ...authorization.map((policy) => policy.evidence)],
        mesh,
      };
    },
  };
}

/** `spec.portLevelMtls` as port numbers with their mode and the line stating it. */
function portLevelModes(doc: Doc): Array<{ port: number; mode: string; evidence: Evidence }> {
  const out: Array<{ port: number; mode: string; evidence: Evidence }> = [];
  for (const entry of doc.source.entries(doc.doc, ['spec', 'portLevelMtls'])) {
    const port = Number(entry.key);
    if (!Number.isFinite(port)) continue;
    // The mode comes from the entry itself when it states one: a merge key inside
    // the port's own map (`8080: { <<: *disable }`) keeps `<<` in the plain value,
    // so the path lookup follows the merge for that shape.
    const value =
      typeof entry.value === 'object' && entry.value !== null
        ? (entry.value as Record<string, unknown>)['mode']
        : undefined;
    const lookup = doc.source.string(doc.doc, ['spec', 'portLevelMtls', entry.key, 'mode']);
    const mode = typeof value === 'string' ? value : lookup?.value;
    if (typeof mode !== 'string') continue;
    out.push({
      port,
      mode,
      evidence: {
        manifest: doc.meta.manifest,
        line: entry.line,
        field: `spec.portLevelMtls.${entry.key}.mode`,
        value: mode,
        note: `Port ${port} is set to ${mode}.`,
        basis: 'direct',
      },
    });
  }
  return out;
}

interface Restriction {
  selects: (workload: Workload) => boolean;
  summary: string;
  evidence: Evidence;
}

function networkPolicyNotes(docs: Doc[]): Restriction[] {
  const restrictions: Restriction[] = [];
  for (const doc of docs) {
    if (doc.meta.kind !== 'NetworkPolicy') continue;
    const selector = readMap(doc.source, doc.doc, ['spec', 'podSelector']);
    const types = doc.source.at(doc.doc, ['spec', 'policyTypes']);
    const policyTypes = Array.isArray(types?.value) ? types.value.map(String) : ['Ingress'];
    if (!policyTypes.includes('Ingress')) continue;
    const ingressRules = doc.source.length(doc.doc, ['spec', 'ingress']);
    restrictions.push({
      selects: (workload) => {
        if (workload.meta.namespace !== doc.meta.namespace) return false;
        return Object.entries(selector.values).every(([key, value]) => workload.labels[key] === value);
      },
      summary: `NetworkPolicy "${doc.meta.name}" admits ${ingressRules === 0 ? 'no' : 'only the listed'} inbound traffic.`,
      evidence: {
        manifest: doc.meta.manifest,
        line: doc.meta.kindLine,
        field: 'spec.policyTypes',
        value: 'Ingress',
        note: `NetworkPolicy "${doc.meta.name}" restricts inbound connections to ${ingressRules === 0 ? 'none' : 'the peers it lists'}, which narrows reach from inside the cluster.`,
        basis: 'direct',
      },
    });
  }
  return restrictions;
}

// --- helpers ---------------------------------------------------------------

function readMap(
  source: YamlSource,
  doc: Parameters<YamlSource['at']>[0],
  path: Array<string | number>
): { values: Record<string, string>; line: number } {
  const entries = source.entries(doc, path);
  const values: Record<string, string> = {};
  for (const entry of entries) values[entry.key] = render(entry.value);
  const at = source.at(doc, path);
  return { values, line: at?.line ?? MAX_LINE_FALLBACK };
}

const MAX_LINE_FALLBACK = 1;

function strongest(paths: ExposurePath[]): Reachability {
  if (paths.some((path) => path.to === 'internet')) return 'internet';
  if (paths.some((path) => path.to === 'cluster')) return 'cluster';
  return 'none';
}

function sortPaths(paths: ExposurePath[]): ExposurePath[] {
  return [...paths].sort((left, right) => {
    if (left.to !== right.to) return left.to === 'internet' ? -1 : 1;
    return left.summary.localeCompare(right.summary);
  });
}

function dedupeAuth(auth: AuthEvidence[]): AuthEvidence[] {
  const seen = new Set<string>();
  const unique: AuthEvidence[] = [];
  for (const entry of auth) {
    const key = `${entry.evidence.manifest}:${entry.evidence.line}:${entry.evidence.field}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(entry);
  }
  return unique.sort((left, right) => left.evidence.line - right.evidence.line);
}

function unique(values: string[]): string[] {
  return [...new Set(values)].sort();
}
