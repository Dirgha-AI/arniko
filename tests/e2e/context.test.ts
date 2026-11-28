/**
 * `arniko context` reads a deployment manifest and reports what is reachable
 * from the internet — with the line it read that from, so the answer can be
 * checked instead of trusted.
 */
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { FIXTURES, runCli } from './helpers.js';

interface Topology {
  analysed: Array<{ manifest: string; kind: string }>;
  services: Array<{
    id: string;
    source: string;
    reachability: string;
    exposure: { value: number; label: string; provenance: { measured: boolean; reachability: string } };
    paths: Array<{ to: string; summary: string; evidence: Array<{ manifest: string; line: number; field: string }> }>;
  }>;
}

describe('arniko context', () => {
  it('reports the published service as internet-facing, from the manifest line that says so', () => {
    const result = runCli(['context', '--target', join(FIXTURES, 'exposed'), '--format', 'json'], { timeoutMs: 120_000 });
    expect(result.status, `context exited ${result.status}; stderr: ${result.stderr.slice(-600)}`).toBe(0);

    const topology = JSON.parse(result.stdout) as Topology;
    expect(topology.analysed.map((entry) => entry.manifest)).toContain('docker-compose.yml');

    const publicApi = topology.services.find((service) => service.id === 'public-api');
    expect(publicApi, `no public-api service; services: ${topology.services.map((s) => s.id).join(', ')}`).toBeDefined();
    expect(publicApi?.reachability).toBe('internet');
    expect(publicApi?.exposure.label).toBe('internet-facing');
    expect(publicApi?.exposure.provenance.measured, 'the exposure factor claims to be measured').toBe(true);

    const path = publicApi?.paths.find((entry) => entry.to === 'internet');
    expect(path, 'the internet hop carries no explanation').toBeDefined();
    const evidence = path?.evidence.find((entry) => entry.manifest === 'docker-compose.yml');
    expect(evidence, 'the internet hop cites no manifest line').toBeDefined();
    expect(evidence?.field).toBe('services.public-api.ports');
    expect(evidence?.line).toBe(5);

    const worker = topology.services.find((service) => service.id === 'internal-worker');
    expect(worker, 'the compose service without a published port is missing').toBeDefined();
    expect(worker?.reachability, 'a service with no published port was reported internet-facing').not.toBe('internet');
  }, 180_000);
});
