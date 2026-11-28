/**
 * The exposure factor and the provider the scoring engine will call.
 *
 * The scale is the contract's: 1.0 / 0.7 / 0.4 / 0.1 on the measured route and
 * 0.5 for unknown, because an unknown factor must never read as safe.
 */

import { describe, expect, it } from 'vitest';
import {
  EXPOSURE_SCALE,
  exposureForFile,
  exposureForFindings,
  unknownExposure,
} from '../../src/context/exposure.js';
import { ManifestExposureProvider } from '../../src/context/scoring-adapter.js';
import { buildTopology } from '../../src/context/topology.js';
import { fixtureDirectory } from './helpers.js';

describe('exposure: the contract scale', () => {
  it('uses exactly the numbers the scoring contract defines', () => {
    expect(EXPOSURE_SCALE).toEqual({
      internetFacing: 1.0,
      internalAuthenticated: 0.7,
      internalNoAuthBoundary: 0.4,
      deployedNotReachable: 0.1,
      unknown: 0.5,
    });
  });
});

describe('exposure: each measured state lands in its bucket', () => {
  const loadBalancer = buildTopology(fixtureDirectory('k8s-loadbalancer'));
  const mesh = buildTopology(fixtureDirectory('k8s-clusterip-mesh'));
  const cronjob = buildTopology(fixtureDirectory('k8s-cronjob'));

  it('internet-facing is 1.0', async () => {
    const web = (await loadBalancer).services[0];
    expect(web?.exposure.value).toBe(1);
    expect(web?.exposure.label).toBe('internet-facing');
  });

  it('internal with transport authentication is 0.7, and the evidence says which kind', async () => {
    const api = (await mesh).services[0];
    expect(api?.exposure.value).toBe(0.7);
    expect(api?.exposure.label).toBe('internal-authenticated');
    expect(api?.exposure.provenance.auth).toBe('transport');
    expect(api?.exposure.provenance.note).toContain('not a user login');
  });

  it('internal with no auth boundary is 0.4', async () => {
    const topology = await buildTopology(fixtureDirectory('compose-published'));
    const db = topology.services.find((service) => service.name === 'db');
    expect(db?.exposure.value).toBe(0.4);
    expect(db?.exposure.label).toBe('internal-no-auth-boundary');
  });

  it('deployed and reachable from nowhere is 0.1', async () => {
    const job = (await cronjob).services[0];
    expect(job?.exposure.value).toBe(0.1);
    expect(job?.exposure.label).toBe('not-reachable');
    expect(job?.exposure.provenance.measured).toBe(true);
  });
});

describe('exposure: a path no service claims is unknown, not safe', () => {
  const topology = buildTopology(fixtureDirectory('mapping'));

  it('resolves a file inside a mapped directory to that service', async () => {
    const resolved = exposureForFile(await topology, 'apps/edge/routes/gateway.ts');
    expect(resolved.service?.name).toBe('gateway');
    expect(resolved.factor.value).toBe(0.4);
  });

  it('returns 0.5 and measured: false for a file outside every mapping', async () => {
    const resolved = exposureForFile(await topology, 'README.md');
    expect(resolved.service).toBeNull();
    expect(resolved.factor.value).toBe(0.5);
    expect(resolved.factor.label).toBe('unknown');
    expect(resolved.factor.provenance.measured).toBe(false);
    expect(resolved.factor.provenance.note).toContain('No service in the analysed manifests claims README.md');
  });
});

describe('exposure: findings', () => {
  const topology = buildTopology(fixtureDirectory('mapping'));

  it('gives each finding the factor of the service that owns its path', async () => {
    const findings = exposureForFindings(await topology, [
      { file: 'libs/orders/checkout.ts', line: 42, title: 'SQL injection' },
      { file: 'apps/edge/server.ts', line: 7 },
      { file: 'docs/setup.md' },
    ]);
    expect(findings.map((finding) => finding.factor.value)).toEqual([0.4, 0.4, 0.5]);
    expect(findings[0]).toMatchObject({ service: 'orders-api', codePath: 'libs/orders', line: 42 });
    expect(findings[1]).toMatchObject({ service: 'gateway' });
    expect(findings[2]).toMatchObject({ service: null, codePath: null });
  });
});

describe('exposure: the provider the scoring engine calls', () => {
  it('answers a path inside a mapped service with that service’s factor and provenance', async () => {
    const provider = await ManifestExposureProvider.load(fixtureDirectory('mapping'));
    const verdict = provider.resolve({ path: 'apps/edge/server.ts' });
    expect(verdict).toMatchObject({ factor: 0.4, measured: true, service: 'gateway' });
    expect(verdict.provenance.source).toBe('manifests');
    expect(verdict.evidence.length).toBeGreaterThan(0);
  });

  it('answers a measured service by name even when no code is mapped to it', async () => {
    const provider = await ManifestExposureProvider.load(fixtureDirectory('k8s-loadbalancer'));
    const verdict = provider.resolve({ path: 'src/web/server.ts', service: 'shop/web' });
    expect(verdict).toMatchObject({ factor: 1, label: 'internet-facing', measured: true, service: 'shop/web' });
  });

  it('takes a named service directly', async () => {
    const provider = await ManifestExposureProvider.load(fixtureDirectory('compose-published'));
    expect(provider.resolve({ path: 'unused', service: 'db' })).toMatchObject({
      factor: 0.4,
      service: 'db',
      measured: true,
    });
  });

  it('answers unknown rather than throwing when nothing was analysed', async () => {
    const provider = await ManifestExposureProvider.load(fixtureDirectory('dockerfile-root'));
    const verdict = provider.resolve({ path: 'src/server.ts' });
    expect(verdict.factor).toBe(0.5);
    expect(verdict.measured).toBe(false);
    expect(verdict.provenance.source).toBe('none');
  });

  it('exposes its id so a scoring engine can list its providers', async () => {
    const provider = await ManifestExposureProvider.load(fixtureDirectory('mapping'));
    expect(provider.id).toBe('manifest-deployment-context');
  });
});

describe('exposure: an unknown factor is never zero', () => {
  it('keeps the contract value even with no manifests at all', () => {
    expect(unknownExposure('nothing read').value).toBe(0.5);
  });
});

describe('exposure: a network-disabled service is deployed and unreachable', () => {
  it('scores 0.1, not 0.4, when nothing can reach it', async () => {
    const topology = await buildTopology(fixtureDirectory('compose-network-none'));
    expect(topology.services[0]?.exposure.value).toBe(0.1);
    expect(topology.services[0]?.exposure.label).toBe('not-reachable');
  });
});

describe('exposure: a repository-root mapping does not outrank a deeper one', () => {
  const topology = buildTopology(fixtureDirectory('mapping-paths'));

  it('gives a file under a specific mapping that service', async () => {
    expect(exposureForFile(await topology, 'services/db/pool.ts').service?.name).toBe('db');
  });

  it('gives every other file the root mapping', async () => {
    expect(exposureForFile(await topology, 'README.md').service?.name).toBe('edge');
  });
});

describe('exposure: an absolute scanner path resolves against the analysed target', () => {
  const topology = buildTopology(fixtureDirectory('mapping'));

  it('matches when the caller passes the root the manifest tree was read from', async () => {
    const root = fixtureDirectory('mapping');
    const findings = exposureForFindings(
      await topology,
      [{ file: `${root}/apps/edge/server.ts`, line: 3 }],
      root
    );
    expect(findings[0]).toMatchObject({ service: 'gateway', codePath: 'apps/edge' });
  });

  it('stays unknown for an absolute path outside the tree', async () => {
    const findings = exposureForFindings(
      await topology,
      [{ file: '/elsewhere/apps/edge/server.ts' }],
      fixtureDirectory('mapping')
    );
    expect(findings[0]?.factor.value).toBe(0.5);
    expect(findings[0]?.service).toBeNull();
  });
});
