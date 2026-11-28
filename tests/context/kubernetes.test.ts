/**
 * Kubernetes manifests, parsed against real files.
 *
 * Each case is a directory of manifests a platform team would actually write, and
 * the assertions are about the conclusion *and* the `file:line` behind it: a
 * reachability claim with no field reference is not a measurement.
 */

import { describe, expect, it } from 'vitest';
import { parseKubernetes } from '../../src/context/kubernetes.js';
import { fixtureFiles } from './helpers.js';

describe('kubernetes: a LoadBalancer Service with an Ingress is internet-facing', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-loadbalancer'));
  const web = parsed.records.find((record) => record.name === 'web');

  it('finds the workload and concludes it is reachable from the internet', () => {
    expect(web).toBeDefined();
    expect(web?.reachability).toBe('internet');
    expect(web?.workloadKind).toBe('Deployment');
    expect(web?.images).toEqual(['ghcr.io/acme/shop-web:1.4.2']);
  });

  it('names spec.type on the line it is written, not the line of the document', () => {
    const loadBalancer = web?.paths.find((path) => path.summary.includes('LoadBalancer'));
    expect(loadBalancer?.to).toBe('internet');
    expect(loadBalancer?.evidence).toContainEqual(
      expect.objectContaining({ manifest: 'web.yaml', line: 35, field: 'spec.type', value: 'LoadBalancer' })
    );
  });

  it('links the Service to the workload through the selector that matched', () => {
    const loadBalancer = web?.paths.find((path) => path.summary.includes('LoadBalancer'));
    expect(loadBalancer?.evidence).toContainEqual(
      expect.objectContaining({ manifest: 'web.yaml', field: 'spec.selector', value: 'app=web' })
    );
  });

  it('reaches the workload through the Ingress as a second route', () => {
    const ingress = web?.paths.find((path) => path.summary.startsWith('Ingress'));
    expect(ingress?.to).toBe('internet');
    expect(ingress?.evidence).toContainEqual(
      expect.objectContaining({ manifest: 'ingress.yaml', line: 9, field: 'spec.ingressClassName', value: 'nginx' })
    );
    expect(ingress?.evidence).toContainEqual(
      expect.objectContaining({ manifest: 'ingress.yaml', line: 18, field: 'spec.rules[].http.paths[].backend.service.name' })
    );
  });

  it('records the ingress authentication as a user gate, without treating it as a boundary on an internet route', () => {
    expect(web?.auth).toContainEqual(
      expect.objectContaining({
        strength: 'user',
        evidence: expect.objectContaining({ manifest: 'ingress.yaml', line: 7 }),
      })
    );
  });

  it('does not invent privilege risks for a manifest that sets runAsNonRoot', () => {
    expect(web?.risks.filter((risk) => risk.kind === 'root-user')).toEqual([]);
  });
});

describe('kubernetes: a ClusterIP Service behind a mesh is not internet-facing', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-clusterip-mesh'));
  const api = parsed.records.find((record) => record.name === 'billing-api');

  it('concludes cluster-level reach only', () => {
    expect(api?.reachability).toBe('cluster');
    expect(api?.paths.every((path) => path.to === 'cluster')).toBe(true);
    expect(api?.paths.some((path) => path.to === 'internet')).toBe(false);
  });

  it('cites spec.type: ClusterIP', () => {
    expect(api?.paths[0]?.evidence).toContainEqual(
      expect.objectContaining({ manifest: 'api.yaml', line: 29, field: 'spec.type', value: 'ClusterIP' })
    );
  });

  it('reads the PeerAuthentication policy as transport authentication', () => {
    const manifests = api?.auth.map((entry) => `${entry.evidence.manifest}:${entry.evidence.line}`) ?? [];
    expect(manifests).toEqual(['peer-authentication.yaml:8']);
    expect(api?.auth.every((entry) => entry.strength === 'transport')).toBe(true);
  });

  it('records the injected namespace as mesh presence, never as authentication', () => {
    expect(api?.mesh.map((entry) => `${entry.manifest}:${entry.line}`)).toContain('namespace.yaml:6');
    expect(api?.mesh[0]?.note).toContain('without a STRICT PeerAuthentication the sidecar accepts plaintext');
  });
});

describe('kubernetes: privilege facts are read from their own fields', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-privileged'));
  const agent = parsed.records.find((record) => record.name === 'agent');
  const kinds = new Set(agent?.risks.map((risk) => risk.kind));

  it('flags privileged, escalation, host namespaces and the host path', () => {
    expect(kinds).toContain('privileged');
    expect(kinds).toContain('privilege-escalation-allowed');
    expect(kinds).toContain('host-network');
    expect(kinds).toContain('host-pid');
    expect(kinds).toContain('host-path-mounted');
  });

  it('points each one at the field that states it', () => {
    const privileged = agent?.risks.find((risk) => risk.kind === 'privileged');
    expect(privileged?.evidence).toMatchObject({
      manifest: 'deployment.yaml',
      line: 25,
      value: 'true',
      basis: 'direct',
    });
    const hostPath = agent?.risks.find((risk) => risk.kind === 'host-path-mounted');
    expect(hostPath?.evidence).toMatchObject({ line: 20, value: '/var/run/docker.sock' });
  });

  it('separates a Secret reference from a credential written into the file', () => {
    const fromSecret = agent?.risks.find((risk) => risk.kind === 'secret-in-env');
    expect(fromSecret?.evidence.value).toContain('db-credentials');
    const literal = agent?.risks.find((risk) => risk.kind === 'credential-in-manifest');
    expect(literal?.severity).toBe('high');
    expect(literal?.evidence.value).toBe('<redacted, 18 characters>');
  });

  it('never puts the secret value in the output', () => {
    expect(JSON.stringify(parsed)).not.toContain('s3cr3t-token-value');
  });

  it('puts hostNetwork on the internet route with an inferred basis', () => {
    expect(agent?.reachability).toBe('internet');
    const route = agent?.paths.find((path) => path.summary.startsWith('hostNetwork'));
    expect(route?.evidence[0]).toMatchObject({ line: 15, basis: 'inferred' });
  });
});

describe('kubernetes: a workload nothing publishes is reachable from nowhere', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-cronjob'));
  const job = parsed.records.find((record) => record.name === 'nightly-report');

  it('reads the CronJob pod template and finds no route', () => {
    expect(job?.workloadKind).toBe('CronJob');
    expect(job?.reachability).toBe('none');
    expect(job?.paths).toEqual([]);
  });
});

describe('kubernetes: an Ingress default backend is a public route', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-ingress-default-backend'));
  const storefront = parsed.records.find((record) => record.name === 'storefront');

  it('routes through spec.defaultBackend even when there are no rules', () => {
    expect(storefront?.reachability).toBe('internet');
    const ingress = storefront?.paths.find((path) => path.summary.startsWith('Ingress'));
    expect(ingress?.to).toBe('internet');
    expect(ingress?.evidence).toContainEqual(
      expect.objectContaining({
        manifest: 'ingress.yaml',
        line: 10,
        field: 'spec.defaultBackend.service.name',
        value: 'storefront',
      })
    );
  });
});

describe('kubernetes: an Ingress backend is namespace-local', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-ingress-namespace'));
  const shop = parsed.records.find((record) => record.id === 'shop/web');
  const staging = parsed.records.find((record) => record.id === 'staging/web');

  it('makes the routed service internet-facing', () => {
    expect(shop?.reachability).toBe('internet');
  });

  it('leaves a same-named Service in another namespace alone', () => {
    expect(staging?.reachability).toBe('cluster');
    expect(staging?.auth).toEqual([]);
  });
});

describe('kubernetes: a workload-scoped mesh policy applies only to its workloads', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-mesh-selector'));
  const payments = parsed.records.find((record) => record.name === 'payments');
  const reports = parsed.records.find((record) => record.name === 'reports');

  it('gives the selected workload transport authentication', () => {
    expect(payments?.auth.map((entry) => entry.evidence.manifest)).toEqual(['peer-authentication.yaml']);
  });

  it('does not give it to a workload the policy does not select', () => {
    expect(reports?.auth).toEqual([]);
  });
});

describe('kubernetes: sidecar injection is not authentication', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-mesh-injection-only'));
  const api = parsed.records.find((record) => record.name === 'billing-api');

  it('reports the mesh presence and no authentication', () => {
    expect(api?.auth).toEqual([]);
    expect(api?.mesh).toHaveLength(1);
    expect(api?.reachability).toBe('cluster');
  });
});

describe('kubernetes: a substituted credential never reaches the output', () => {
  const manifest = [
    'apiVersion: v1',
    'kind: Pod',
    'metadata:',
    '  name: job',
    'spec:',
    '  containers:',
    '    - name: job',
    '      image: ghcr.io/acme/job:1.0.0',
    '      env:',
    '        - name: DB_PASSWORD',
    '          value: "${DB_PASSWORD:-hunter2-not-a-real-password}"',
  ].join('\n');
  const parsed = parseKubernetes([{ manifest: 'pod.yaml', text: manifest }]);
  const risk = parsed.records[0]?.risks.find((candidate) => candidate.kind === 'credential-in-manifest');

  it('redacts the substitution and any default written after it', () => {
    expect(risk?.evidence.value).toMatch(/^<redacted, \d+ characters>$/);
    expect(risk?.severity).toBe('low');
  });

  it('keeps the default out of every field of the record', () => {
    expect(JSON.stringify(parsed)).not.toContain('hunter2');
  });
});

describe('kubernetes: documents that are not manifests are not guessed at', () => {
  it('ignores YAML with no apiVersion, such as a CI workflow', () => {
    const parsed = parseKubernetes([{ manifest: 'ci.yml', text: 'jobs:\n  build:\n    runs-on: ubuntu-24.04\n' }]);
    expect(parsed.records).toEqual([]);
    expect(parsed.analysed).toEqual([]);
  });

  it('reports a manifest with a syntax error instead of dropping it', () => {
    const parsed = parseKubernetes([
      { manifest: 'broken.yaml', text: 'apiVersion: v1\nkind: Service\nmetadata:\n  name: [unclosed\n' },
    ]);
    expect(parsed.skipped).toHaveLength(1);
    expect(parsed.skipped[0]?.reason).toContain('syntax error');
  });
});

describe('kubernetes: a workload-scoped PERMISSIVE policy overrides a namespace STRICT one', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-mesh-permissive-override'));
  const access = parsed.records.find((record) => record.name === 'access');
  const legacy = parsed.records.find((record) => record.name === 'legacy');

  it('keeps the namespace workload authenticated', () => {
    expect(access?.auth).toHaveLength(1);
    expect(access?.auth[0]?.evidence.value).toBe('STRICT');
  });

  it('does not authenticate the workload its own PERMISSIVE policy covers', () => {
    expect(legacy?.auth).toEqual([]);
  });
});

describe('kubernetes: labels supplied through a merge key still match a selector', () => {
  const manifest = [
    'x-labels: &labels',
    '  app: web',
    '',
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  name: web',
    '  namespace: shop',
    'spec:',
    '  selector:',
    '    matchLabels:',
    '      app: web',
    '  template:',
    '    metadata:',
    '      labels:',
    '        <<: *labels',
    '    spec:',
    '      securityContext:',
    '        runAsNonRoot: true',
    '      containers:',
    '        - name: web',
    '          image: ghcr.io/acme/web:1.0.0',
    '---',
    'apiVersion: v1',
    'kind: Service',
    'metadata:',
    '  name: web',
    '  namespace: shop',
    'spec:',
    '  type: LoadBalancer',
    '  selector:',
    '    app: web',
  ].join('\n');
  const parsed = parseKubernetes([{ manifest: 'web.yaml', text: manifest }]);

  it('reads the pod labels through the merge and keeps the route', () => {
    const web = parsed.records.find((record) => record.name === 'web');
    expect(web?.reachability).toBe('internet');
  });
});

describe('kubernetes: port-level mTLS decides for the port the workload serves', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-mesh-unset-selector'));
  const web = parsed.records.find((record) => record.name === 'web');

  it('does not claim transport authentication for a port that accepts plaintext', () => {
    expect(web?.ports).toEqual([8080]);
    expect(web?.auth).toEqual([]);
  });

  it('says which port was disabled and where it is written', () => {
    const note = web?.mesh.find((entry) => entry.field === 'spec.portLevelMtls.8080.mode');
    expect(note).toBeDefined();
    expect(note?.value).toBe('DISABLE');
    expect(note?.line).toBe(21);
    expect(note?.note).toContain('plaintext is accepted there');
  });
});

describe('kubernetes: served ports come from the Service too', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-mesh-targetport'));
  const web = parsed.records.find((record) => record.name === 'web');

  it('resolves a targetPort the pod does not declare as a container port', () => {
    expect(web?.ports).toContain(8080);
    expect(web?.auth).toEqual([]);
  });
});

describe('kubernetes: a namespace-wide policy cannot set port modes', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-mesh-namespace-ports'));
  const web = parsed.records.find((record) => record.name === 'web');

  it('keeps the STRICT authentication, because Istio ignores port entries without a selector', () => {
    expect(web?.auth).toHaveLength(1);
    expect(web?.auth[0]?.evidence.value).toBe('STRICT');
    expect(web?.mesh.some((entry) => entry.field.startsWith('spec.portLevelMtls'))).toBe(false);
  });
});

describe('kubernetes: port modes supplied through a merge key still apply', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-mesh-merged-ports'));
  const web = parsed.records.find((record) => record.name === 'web');

  it('reads the DISABLE from the merged map', () => {
    const note = web?.mesh.find((entry) => entry.field === 'spec.portLevelMtls.8080.mode');
    expect(note?.value).toBe('DISABLE');
    expect(web?.auth).toEqual([]);
  });
});

describe('kubernetes: a merge key inside a port entry still states the mode', () => {
  const parsed = parseKubernetes(fixtureFiles('k8s-mesh-merged-port-entry'));
  const web = parsed.records.find((record) => record.name === 'web');

  it('resolves the mode through the entry-level merge', () => {
    const note = web?.mesh.find((entry) => entry.field === 'spec.portLevelMtls.8080.mode');
    expect(note?.value).toBe('DISABLE');
    expect(web?.auth).toEqual([]);
  });
});
