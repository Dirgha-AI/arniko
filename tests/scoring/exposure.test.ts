/**
 * Exposure from deployment descriptors.
 *
 * The point of this resolver is to answer only when a document answers. These
 * tests fail if it invents exposure for a repository with no descriptor, if it
 * reads a published port as internal or an `expose` as internet-facing, if an
 * Ingress does not upgrade a ClusterIP service, or if it crashes on a manifest it
 * cannot parse.
 */

import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import {
  deployedServices,
  exposureFor,
  readDeploymentInventory,
} from '../../src/scoring/index.js';

const trees: string[] = [];

function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-exposure-'));
  trees.push(root);
  for (const [path, contents] of Object.entries(files)) {
    const full = join(root, path);
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, contents);
  }
  return root;
}

afterAll(() => {
  while (trees.length > 0) rmSync(trees.pop()!, { recursive: true, force: true });
});

const COMPOSE = `services:
  api:
    image: example/api
    ports:
      - "3000:3000"
  worker:
    image: example/worker
  admin:
    image: example/admin
    ports:
      - "127.0.0.1:9000:9000"
  metrics:
    image: example/metrics
    expose:
      - "9100"
`;

describe('compose files', () => {
  it('reads a published host port as internet-facing, and says which file said so', () => {
    const inventory = readDeploymentInventory(tree({ 'docker-compose.yml': COMPOSE }));

    expect(exposureFor(inventory, 'api')).toEqual({
      band: 'internet',
      evidence: 'docker-compose.yml: service "api" publishes host ports 3000:3000',
    });
  });

  it('reads a loopback-only publish as internal', () => {
    const inventory = readDeploymentInventory(tree({ 'docker-compose.yml': COMPOSE }));

    expect(exposureFor(inventory, 'admin')?.band).toBe('internal');
  });

  it('reads expose without a host publish as internal', () => {
    const inventory = readDeploymentInventory(tree({ 'docker-compose.yml': COMPOSE }));

    expect(exposureFor(inventory, 'metrics')?.band).toBe('internal');
    expect(exposureFor(inventory, 'metrics')?.evidence).toContain('without publishing a host port');
  });

  it('leaves a service with no port information unknown rather than assuming', () => {
    const inventory = readDeploymentInventory(tree({ 'docker-compose.yml': COMPOSE }));

    expect(exposureFor(inventory, 'worker')).toBeUndefined();
  });
});

describe('kubernetes manifests', () => {
  const clusterIp = `apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  type: ClusterIP
  ports:
    - port: 80
`;

  it('reads a Service type into a band', () => {
    const inventory = readDeploymentInventory(tree({ 'k8s/service.yaml': clusterIp }));

    expect(exposureFor(inventory, 'web')).toEqual({
      band: 'internal',
      evidence: 'k8s/service.yaml: Service "web" is type ClusterIP',
    });
  });

  it('upgrades a ClusterIP service that an Ingress routes to', () => {
    const ingress = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ingress
spec:
  rules:
    - host: example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
`;
    const inventory = readDeploymentInventory(
      tree({ 'k8s/service.yaml': clusterIp, 'k8s/ingress.yaml': ingress })
    );

    expect(exposureFor(inventory, 'web')?.band).toBe('internet');
    expect(exposureFor(inventory, 'web')?.evidence).toContain('Ingress routes to service "web"');
  });

  it('reads LoadBalancer as internet-facing', () => {
    const inventory = readDeploymentInventory(
      tree({ 'deploy/svc.yml': clusterIp.replace('ClusterIP', 'LoadBalancer') })
    );

    expect(exposureFor(inventory, 'web')?.band).toBe('internet');
  });

  it('registers a workload as internal when nothing exposes it', () => {
    const deployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: jobs
spec:
  template: {}
`;
    const inventory = readDeploymentInventory(tree({ 'k8s/deploy.yaml': deployment }));

    expect(exposureFor(inventory, 'jobs')).toMatchObject({ band: 'internal' });
  });

  it('keeps reading other documents after one it cannot parse', () => {
    const inventory = readDeploymentInventory(
      tree({ 'k8s/broken.yaml': 'kind: [unclosed', 'k8s/service.yaml': clusterIp })
    );

    expect(deployedServices(inventory)).toContain('web');
  });
});

describe('Dockerfiles', () => {
  it('reads EXPOSE as internal, with the port as evidence', () => {
    const root = tree({ 'api/Dockerfile': 'FROM node:24\nEXPOSE 8080\n' });
    const inventory = readDeploymentInventory(root);

    expect(deployedServices(inventory)).toContain('api');
    expect(exposureFor(inventory, 'api')).toMatchObject({ band: 'internal' });
    expect(exposureFor(inventory, 'api')?.evidence).toContain('EXPOSE 8080');
  });
});

describe('what is not there', () => {
  it('reports nothing for a repository with no descriptor', () => {
    const inventory = readDeploymentInventory(tree({ 'src/app.ts': 'export const x = 1;\n' }));

    expect(deployedServices(inventory)).toEqual([]);
    expect(inventory.files).toEqual([]);
  });

  it('reports nothing for a service nobody deploys', () => {
    const inventory = readDeploymentInventory(tree({ 'docker-compose.yml': COMPOSE }));

    expect(exposureFor(inventory, 'not-deployed')).toBeUndefined();
    expect(exposureFor(inventory, undefined)).toBeUndefined();
  });

  it('reports nothing for a target that does not exist', () => {
    const inventory = readDeploymentInventory(join(tmpdir(), 'arniko-no-such-target'));

    expect(deployedServices(inventory)).toEqual([]);
  });
});

describe('documents that fail to convert', () => {
  it('skips a Kubernetes document whose toJS throws and still reads the next document', () => {
    const inventory = readDeploymentInventory(
      tree({
        'k8s/app.yaml': '!!merge a: 1\n---\nkind: Service\nmetadata:\n  name: api\nspec:\n  type: LoadBalancer\n',
      }),
    );

    expect(exposureFor(inventory, 'api')?.band).toBe('internet');
  });

  it('does not crash on a compose file whose first document toJS throws', () => {
    const inventory = readDeploymentInventory(
      tree({
        'docker-compose.yml': '!!merge a: 1\nservices:\n  api:\n    ports: ["80:80"]\n',
      }),
    );

    expect(inventory.files).toEqual([]);
    expect(deployedServices(inventory)).toEqual([]);
  });
});
