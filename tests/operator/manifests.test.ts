/**
 * The CRD is the part a cluster enforces, and the operator is the part that has
 * to live inside it. A schema that forbids a field the operator writes rejects
 * every status patch with a 422 at runtime, which reads as a broken operator and
 * is really a broken manifest.
 *
 * So the manifest is read here and compared with the vocabulary in the code.
 */

import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { parse as parseYaml, parseAllDocuments } from 'yaml';
import { TARGET_TYPES, parseScanSpec } from '../../src/operator/crd.js';

const crd = parseYaml(readFileSync(new URL('../../deploy/operator/crd.yaml', import.meta.url), 'utf8')) as {
  spec: {
    group: string;
    scope: string;
    names: { kind: string; plural: string };
    versions: Array<{
      name: string;
      served: boolean;
      storage: boolean;
      subresources?: Record<string, unknown>;
      schema: { openAPIV3Schema: { properties: Record<string, Record<string, unknown>> } };
    }>;
  };
};

const version = crd.spec.versions[0]!;
const schema = version.schema.openAPIV3Schema.properties;
const spec = schema['spec'] as { required: string[]; properties: Record<string, Record<string, unknown>> };
const status = schema['status'] as { properties: Record<string, Record<string, unknown>> };

describe('the ArnikoScan CRD', () => {
  it('is namespaced, served and stored, with a status subresource', () => {
    expect(crd.spec.group).toBe('arniko.dirgha.ai');
    expect(crd.spec.scope).toBe('Namespaced');
    expect(crd.spec.names).toMatchObject({ kind: 'ArnikoScan', plural: 'arnikoscans' });
    expect(version.name).toBe('v1alpha1');
    expect(version.served).toBe(true);
    expect(version.storage).toBe(true);
    expect(version.subresources).toHaveProperty('status');
  });

  it('requires a target, so a resource cannot describe a scan of nothing', () => {
    expect(spec.required).toContain('target');
    expect(spec.properties['target']).toMatchObject({ type: 'string', minLength: 1 });
  });

  it('offers exactly the target types the operator accepts', () => {
    expect(spec.properties['targetType']!['enum']).toEqual([...TARGET_TYPES]);
  });

  it('allows every phase the operator writes', () => {
    const phases = status.properties['phase']!['enum'] as string[];
    for (const phase of ['Pending', 'Running', 'Succeeded', 'Failed']) {
      expect(phases).toContain(phase);
    }
  });

  it('allows every condition type the operator writes', () => {
    const conditions = status.properties['conditions'] as {
      items: { properties: { type: { enum: string[] }; status: { enum: string[] } } };
    };
    expect(conditions.items.properties.type.enum).toEqual(['Ready', 'ScanSucceeded']);
    expect(conditions.items.properties.status.enum).toEqual(['True', 'False', 'Unknown']);
  });

  it('lets findings be null, which is the shape a run that analysed nothing reports', () => {
    const findings = (status.properties['lastRun'] as {
      properties: { findings: { nullable?: boolean; description?: string } };
    }).properties.findings;
    expect(findings.nullable).toBe(true);
    expect(findings.description).toMatch(/never a zero/i);
  });

  it('accepts the example resource as it stands', () => {
    const example = parseYaml(
      readFileSync(new URL('../../deploy/operator/example-scan.yaml', import.meta.url), 'utf8')
    ) as { spec: unknown };
    const parsed = parseScanSpec(example.spec);
    expect(parsed.ok).toBe(true);
    expect(parsed.ok && parsed.spec).toMatchObject({
      target: '/srv/sources/payments-api',
      targetType: 'repository',
      schedule: '0 3 * * *',
    });
  });
});

interface OperatorDeployment {
  kind: string;
  metadata: { name: string; namespace: string };
  spec: {
    template: {
      metadata: { labels: Record<string, string> };
      spec: {
        serviceAccountName: string;
        automountServiceAccountToken?: boolean;
        securityContext?: {
          runAsNonRoot?: boolean;
          seccompProfile?: { type?: string };
        };
        containers: Array<{
          name: string;
          image: string;
          imagePullPolicy?: string;
          command?: string[];
          args: string[];
          resources?: {
            requests?: Record<string, string>;
            limits?: Record<string, string>;
          };
          securityContext?: {
            allowPrivilegeEscalation?: boolean;
            readOnlyRootFilesystem?: boolean;
            capabilities?: { drop?: string[] };
            seccompProfile?: { type?: string };
          };
          livenessProbe?: { exec?: { command?: string[] } };
          readinessProbe?: { exec?: { command?: string[] } };
          volumeMounts?: Array<{ name: string; mountPath: string; readOnly?: boolean }>;
        }>;
        volumes?: Array<{
          name: string;
          projected?: {
            sources?: Array<{
              serviceAccountToken?: { path?: string; expirationSeconds?: number };
              configMap?: { name?: string; items?: Array<{ key: string; path: string }> };
            }>;
          };
        }>;
      };
    };
  };
}

const deployment = parseAllDocuments(
  readFileSync(new URL('../../deploy/operator/deployment.yaml', import.meta.url), 'utf8')
)
  .map((document) => document.toJS() as Partial<OperatorDeployment>)
  .find((document) => document.kind === 'Deployment') as OperatorDeployment;

const podSpec = deployment.spec.template.spec;
const operatorContainer = podSpec.containers[0]!;
const operatorArgs = operatorContainer.args;

describe('the operator Deployment', () => {
  it('runs the CLI through node, because the image has no entrypoint of its own', () => {
    expect(operatorContainer.command).toEqual(['node', '/app/dist/cli.js']);
    expect(operatorArgs.slice(0, 2)).toEqual(['operator', '--namespace']);
  });

  it('pins the image by digest and always pulls it', () => {
    expect(operatorContainer.image).toMatch(/^ghcr\.io\/dirgha-ai\/arniko:0\.3\.1@sha256:[0-9a-f]{64}$/);
    expect(operatorContainer.imagePullPolicy).toBe('Always');
  });

  it('sets CPU and memory limits as well as requests', () => {
    expect(operatorContainer.resources?.limits?.cpu).toBeDefined();
    expect(operatorContainer.resources?.limits?.memory).toBe('2Gi');
    expect(operatorContainer.resources?.requests?.cpu).toBe('250m');
    expect(operatorContainer.resources?.requests?.memory).toBe('512Mi');
  });

  it('runs with RuntimeDefault seccomp, no privilege escalation and a read-only root', () => {
    expect(podSpec.securityContext?.runAsNonRoot).toBe(true);
    expect(podSpec.securityContext?.seccompProfile?.type).toBe('RuntimeDefault');
    expect(operatorContainer.securityContext?.seccompProfile?.type).toBe('RuntimeDefault');
    expect(operatorContainer.securityContext?.allowPrivilegeEscalation).toBe(false);
    expect(operatorContainer.securityContext?.readOnlyRootFilesystem).toBe(true);
    expect(operatorContainer.securityContext?.capabilities?.drop).toEqual(['ALL']);
  });

  it('turns off the default token mount and mounts a projected token instead', () => {
    expect(podSpec.automountServiceAccountToken).toBe(false);
    const mount = operatorContainer.volumeMounts?.find(
      (candidate) => candidate.mountPath === '/var/run/secrets/kubernetes.io/serviceaccount'
    );
    expect(mount?.readOnly).toBe(true);
    const volume = podSpec.volumes?.find((candidate) => candidate.name === mount?.name);
    expect(volume?.projected?.sources).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ serviceAccountToken: expect.objectContaining({ path: 'token' }) }),
        expect.objectContaining({ configMap: expect.objectContaining({ name: 'kube-root-ca.crt' }) }),
      ])
    );
  });

  it('probes with the identity check, on the namespace the operator watches', () => {
    const namespace = operatorArgs[operatorArgs.indexOf('--namespace') + 1];
    expect(namespace).toBe('security');
    const expected = ['node', '/app/dist/cli.js', 'operator', '--namespace', namespace, '--check'];
    expect(operatorContainer.livenessProbe?.exec?.command).toEqual(expected);
    expect(operatorContainer.readinessProbe?.exec?.command).toEqual(expected);
  });
});

interface OperatorNetworkPolicy {
  kind: string;
  metadata: { namespace: string };
  spec: {
    podSelector: { matchLabels?: Record<string, string> };
    policyTypes?: string[];
    ingress?: unknown[];
    egress?: Array<{ to?: unknown[]; ports?: Array<{ protocol?: string; port?: number }> }>;
  };
}

function readNetworkPolicy(): OperatorNetworkPolicy {
  return parseYaml(
    readFileSync(new URL('../../deploy/operator/networkpolicy.yaml', import.meta.url), 'utf8')
  ) as OperatorNetworkPolicy;
}

describe('the operator NetworkPolicy', () => {
  it('selects the operator pods in the namespace the Deployment uses', () => {
    const policy = readNetworkPolicy();
    expect(policy.kind).toBe('NetworkPolicy');
    expect(policy.metadata.namespace).toBe(deployment.metadata.namespace);
    expect(policy.spec.podSelector.matchLabels).toEqual(deployment.spec.template.metadata.labels);
  });

  it('accepts no ingress and allows only DNS and HTTPS egress', () => {
    const policy = readNetworkPolicy();
    expect(policy.spec.policyTypes).toEqual(['Ingress', 'Egress']);
    expect(policy.spec.ingress).toEqual([]);
    const egress = policy.spec.egress ?? [];
    const ports = egress.flatMap((rule) => rule.ports ?? []);
    expect(
      ports
        .filter((port) => port.port === 53)
        .map((port) => port.protocol)
        .sort()
    ).toEqual(['TCP', 'UDP']);
    const httpsRule = egress.find((rule) => (rule.ports ?? []).some((port) => port.port === 443));
    expect(httpsRule?.ports).toEqual([{ protocol: 'TCP', port: 443 }]);
    // No pod selector on the HTTPS rule: the API server is not a pod.
    expect(httpsRule?.to).toBeUndefined();
  });
});
