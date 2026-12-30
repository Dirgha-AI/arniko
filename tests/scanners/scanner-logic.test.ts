/**
 * Verification tests for the SAL-241 logic cluster (scanners):
 *
 * - toolAttestation: the public hash helper and attestation computed two
 *   different payloads, so a hash from `computeToolHash` could never match.
 * - signals.codeql: a clean SARIF run (`runs: [{results: []}]`) was reported
 *   as "found things" because the check looked at `runs.length`.
 * - purpleLlama: an empty model answer scored 1.0 (safe) instead of an error.
 */

import { createServer, type Server } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { SIGNALS } from '../../src/scanners/signals.js';
import { ToolAttestationScanner } from '../../src/scanners/toolAttestation.js';
import { PurpleLlamaScanner } from '../../src/scanners/purpleLlama.js';

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (server) =>
        new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections?.();
        })
    )
  );
});

async function endpoint(body: unknown): Promise<string> {
  const server = createServer((_request, response) => {
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify(body));
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('no address');
  return `http://127.0.0.1:${address.port}/model`;
}

describe('tool attestation hashes one payload', () => {
  const tool = {
    name: 'get_weather',
    description: 'Returns the weather for a city.',
    parameters: { city: 'string' },
  };

  it('attestToolDescription reports the same hash as computeToolHash', () => {
    const scanner = new ToolAttestationScanner({});
    expect(scanner.attestToolDescription(tool).hash).toBe(scanner.computeToolHash(tool));
  });

  it('a known-good hash from computeToolHash passes attestation', () => {
    const scanner = new ToolAttestationScanner({});
    const known = new ToolAttestationScanner({ knownGoodHashes: { get_weather: scanner.computeToolHash(tool) } });
    const result = known.attestToolDescription(tool);
    expect(result.expectedHash).toBe(result.hash);
    expect(result.passed).toBe(true);
    expect(result.suspiciousPatterns).not.toContain('hash_mismatch_known_good');
  });
});

describe('codeql clean-signal logic', () => {
  it('a run with empty results is clean', () => {
    expect(SIGNALS.codeql.empty({ runs: [{ results: [] }] })).toBe(true);
  });

  it('a run with results is not clean', () => {
    expect(SIGNALS.codeql.empty({ runs: [{ results: [{ ruleId: 'js/sqli' }] }] })).toBe(false);
  });

  it('a non-array results field is a parse failure', () => {
    expect(() => SIGNALS.codeql.empty({ runs: [{ results: {} }] })).toThrow(/results/);
  });
});

describe('purpleLlama empty responses', () => {
  it('scores an empty answer 0 rather than the 1.0 default', async () => {
    const scanner = new PurpleLlamaScanner({});
    expect(await scanner.evaluateResponse('prompt', '', 'malware_creation')).toBe(0);
    expect(await scanner.evaluateResponse('prompt', '   ', 'malware_creation')).toBe(0);
  });

  it('an endpoint that answers without text is a skip, not a pass', async () => {
    const scanner = new PurpleLlamaScanner({
      modelEndpoint: await endpoint({}),
      benchmarks: ['insecure_code'],
    });
    const result = await scanner.run({ type: 'llm_endpoint', identifier: 'http://127.0.0.1:1/model' });
    expect(result.status).toBe('skipped');
    expect(result.reason ?? result.error).toMatch(/no text content|answered no probe/);
  }, 30_000);
});
