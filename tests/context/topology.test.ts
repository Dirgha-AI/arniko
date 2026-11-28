/**
 * Building one topology from a tree, end to end: the factor a service gets, the
 * code it maps to, and the promise that two runs produce the same bytes.
 */

import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { exposureForFile } from '../../src/context/exposure.js';
import { buildTopology } from '../../src/context/topology.js';
import { fixtureDirectory } from './helpers.js';

describe('topology: factors come from the manifests', () => {
  const topology = buildTopology(fixtureDirectory('compose-published'));
  const byName = async (name: string) =>
    (await topology).services.find((service) => service.name === name);

  it('gives a published service 1.00 and an internal one 0.40', async () => {
    expect((await byName('web'))?.exposure.value).toBe(1);
    expect((await byName('admin'))?.exposure.value).toBe(0.4);
  });

  it('says the factor was measured from manifests, and names them', async () => {
    const web = await byName('web');
    expect(web?.exposure.provenance).toMatchObject({
      source: 'manifests',
      measured: true,
      reachability: 'internet',
    });
    expect(web?.exposure.provenance.manifests).toEqual(['docker-compose.yml']);
  });

  it('orders the services by how exposed they are', async () => {
    expect((await topology).services[0]?.exposure.value).toBe(1);
    expect((await topology).services[0]?.name).toBe('web');
  });

  it('sorts every list so two runs are byte-identical', async () => {
    const again = await buildTopology(fixtureDirectory('compose-published'));
    expect(JSON.stringify(again)).toBe(JSON.stringify(await topology));
  });

  it('attributes a compose build context to the directory it names', async () => {
    const web = await byName('web');
    expect(web?.code).toMatchObject({ method: 'build-context', path: '' });
    expect(web?.code?.reason).toContain('the repository root');
  });
});

describe('topology: mapping services to code', () => {
  const topology = buildTopology(fixtureDirectory('mapping'));

  it('uses the explicit mapping file first', async () => {
    const gateway = (await topology).services.find((service) => service.name === 'gateway');
    expect(gateway?.code).toMatchObject({ method: 'mapping-file', path: 'apps/edge' });
    expect(gateway?.code?.reason).toContain('arniko-context.json:3');
  });

  it('falls back to the image repository and the package it names', async () => {
    const orders = (await topology).services.find((service) => service.name === 'orders-api');
    expect(orders?.code).toMatchObject({ method: 'image-repository', path: 'libs/orders' });
  });

  it('leaves an unmatchable service unknown rather than guessing', async () => {
    const unknown = (await topology).services.find((service) => service.name === 'unknown-service');
    expect(unknown?.code).toBeNull();
    expect((await topology).warnings.join(' ')).toContain('unknown-service');
  });
});

describe('topology: a Dockerfile a compose file builds joins that service', () => {
  const root = mkdtempSync(join(tmpdir(), 'arniko-context-'));
  writeFileSync(
    join(root, 'docker-compose.yml'),
    ['services:', '  api:', '    build: .', '    ports:', '      - "8080:8080"'].join('\n')
  );
  writeFileSync(join(root, 'Dockerfile'), ['FROM node:22-alpine', 'EXPOSE 8080', 'CMD ["node", "server.js"]'].join('\n'));

  it('puts the image root-user risk on the service that runs the image', async () => {
    const topology = await buildTopology(root);
    const api = topology.services.find((service) => service.name === 'api');
    expect(topology.buildFiles[0]?.serviceIds).toEqual(['api']);
    const rootUser = api?.risks.find((risk) => risk.kind === 'root-user');
    expect(rootUser?.class).toBe('privilege');
    expect(rootUser?.evidence.manifest).toBe('Dockerfile');
  });

  it('keeps the network exposure on the port, still 1.00', async () => {
    const topology = await buildTopology(root);
    const api = topology.services.find((service) => service.name === 'api');
    expect(api?.exposure.value).toBe(1);
    expect(api?.paths[0]?.evidence[0]?.field).toBe('services.api.ports');
  });
});

describe('topology: an empty tree measures nothing and says so', () => {
  const root = mkdtempSync(join(tmpdir(), 'arniko-context-empty-'));
  writeFileSync(join(root, 'README.md'), '# nothing deployed here\n');

  it('reports no service and a warning that no manifest was found', async () => {
    const topology = await buildTopology(root);
    expect(topology.services).toEqual([]);
    expect(topology.buildFiles).toEqual([]);
    expect(topology.warnings.join(' ')).toContain('No Kubernetes manifest, compose file or Dockerfile was found');
  });
});

describe('topology: a Dockerfile named inside a build context is found there', () => {
  it('links api/Dockerfile.prod from build.dockerfile to the service', async () => {
    const topology = await buildTopology(fixtureDirectory('compose-dockerfile-context'));
    const api = topology.services.find((service) => service.name === 'api');
    expect(topology.buildFiles.map((file) => file.manifest)).toEqual(['api/Dockerfile.prod']);
    expect(topology.buildFiles[0]?.serviceIds).toEqual(['api']);
    expect(api?.risks.map((risk) => risk.kind)).toContain('root-user');
  });
});

describe('topology: every path a mapping names is used', () => {
  const topology = buildTopology(fixtureDirectory('mapping-paths'));

  it('resolves a finding under either directory of a list mapping', async () => {
    const resolved = exposureForFile(await topology, 'db/index.ts');
    expect(resolved.service?.name).toBe('db');
    const db = (await topology).services.find((service) => service.name === 'db');
    expect(db?.code?.paths).toEqual(['services/db', 'db']);
  });

  it('treats a mapping to "." as the repository root', async () => {
    const edge = (await topology).services.find((service) => service.name === 'edge');
    expect(edge?.code).toMatchObject({ path: '', paths: [''] });
    const resolved = exposureForFile(await topology, 'apps/edge/index.ts');
    expect(resolved.service?.name).toBe('edge');
  });
});

describe('topology: graph entry points break a tie between same-named directories', () => {
  it('picks the directory that serves traffic when the graph says so', async () => {
    const topology = await buildTopology(fixtureDirectory('mapping-ambiguity'), {
      entryPoints: [{ file: 'services/api/src/server.ts', kind: 'http', detail: 'GET /api' }],
    });
    const api = topology.services.find((service) => service.name === 'api');
    expect(api?.code?.path).toBe('services/api');
    expect(api?.code?.entryPoints).toEqual(['services/api/src/server.ts']);
  });

  it('falls back to the path alone without graph data, and says nothing about entry points', async () => {
    const topology = await buildTopology(fixtureDirectory('mapping-ambiguity'));
    const api = topology.services.find((service) => service.name === 'api');
    expect(api?.code?.path).toBe('lib/api');
    expect(api?.code?.entryPoints).toEqual([]);
  });

  it('warns when an internet-facing service maps to code with no HTTP entry point', async () => {
    const topology = await buildTopology(fixtureDirectory('mapping-ambiguity'), {
      entryPoints: [{ file: 'docs/examples/serve.ts', kind: 'http' }],
    });
    expect(topology.warnings.join(' ')).toContain('no HTTP entry point from the code graph');
  });
});
