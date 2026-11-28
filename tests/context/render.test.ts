/**
 * The printed report: every claim on a line with its `manifest:line`, and a
 * section that says what was not analysed rather than leaving it out.
 */

import { describe, expect, it } from 'vitest';
import { exposureForFindings } from '../../src/context/exposure.js';
import { renderTopologyText, topologyToJson } from '../../src/context/render.js';
import { buildTopology } from '../../src/context/topology.js';
import { fixtureDirectory } from './helpers.js';

describe('render: text', () => {
  it('prints the service table, the route and the evidence line behind it', async () => {
    const topology = await buildTopology(fixtureDirectory('compose-published'));
    const text = renderTopologyText(topology, { root: 'compose-published' });
    expect(text).toContain('Deployment context for compose-published');
    expect(text).toContain('Services');
    expect(text).toMatch(/web\s+compose service\s+internet-facing\s+1\.00/);
    expect(text).toContain('docker-compose.yml:5  services.web.ports = 0.0.0.0:8080:80');
    expect(text).toContain('Exposure scale: 1.00 internet-facing');
  });

  it('prints the Dockerfile section with the port documented and the user', async () => {
    const topology = await buildTopology(fixtureDirectory('dockerfile-root'));
    const text = renderTopologyText(topology, { root: 'dockerfile-root' });
    expect(text).toContain('No service was found.');
    expect(text).toContain('no USER instruction');
    expect(text).toContain('Dockerfile:11  EXPOSE 8080  documents the port; it publishes nothing');
  });

  it('lists what it could not read', async () => {
    const topology = await buildTopology(fixtureDirectory('compose-published'));
    const withSkips = {
      ...topology,
      skipped: [{ manifest: 'charts/web.yaml', reason: 'contains template placeholders' }],
      warnings: ['one service could not be matched'],
    };
    const text = renderTopologyText(withSkips, { root: 'x' });
    expect(text).toContain('Not analysed');
    expect(text).toContain('charts/web.yaml  contains template placeholders');
    expect(text).toContain('Notes');
    expect(text).toContain('one service could not be matched');
  });

  it('prints the factor each finding would receive', async () => {
    const topology = await buildTopology(fixtureDirectory('mapping'));
    const findings = exposureForFindings(topology, [
      { file: 'libs/orders/checkout.ts', line: 42 },
      { file: 'note.md' },
    ]);
    const text = renderTopologyText(topology, { root: 'mapping', findings });
    expect(text).toContain('Findings');
    expect(text).toContain('libs/orders/checkout.ts:42 → orders-api  exposure 0.40 internal-no-auth-boundary');
    expect(text).toContain('note.md → no service claims this file  exposure 0.50 unknown');
  });

  it('names the service as unknown when nothing maps to its code', async () => {
    const topology = await buildTopology(fixtureDirectory('k8s-loadbalancer'));
    const text = renderTopologyText(topology, { root: 'k8s-loadbalancer' });
    expect(text).toContain('code: unknown — no image repository, directory or mapping names this service');
  });
});

describe('render: json', () => {
  it('is the whole topology, deterministic and parseable', async () => {
    const topology = await buildTopology(fixtureDirectory('k8s-loadbalancer'));
    const first = topologyToJson(topology);
    const second = topologyToJson(await buildTopology(fixtureDirectory('k8s-loadbalancer')));
    expect(first).toBe(second);
    const parsed = JSON.parse(first) as { services: Array<{ exposure: { value: number } }> };
    expect(parsed.services[0]?.exposure.value).toBe(1);
  });
});
