/**
 * Compose files, parsed against a real one with the four cases that matter: a
 * port published on every interface, a port bound to loopback, a service with no
 * published port, and a service that gives itself away.
 */

import { describe, expect, it } from 'vitest';
import { parseCompose } from '../../src/context/compose.js';
import { fixtureFiles } from './helpers.js';

const parsed = parseCompose(fixtureFiles('compose-published'));
const byName = (name: string) => parsed.records.find((record) => record.name === name);

describe('compose: a service published on 0.0.0.0 is internet-facing', () => {
  const web = byName('web');

  it('concludes internet reach and cites the port binding', () => {
    expect(web?.reachability).toBe('internet');
    expect(web?.paths[0]?.evidence[0]).toMatchObject({
      manifest: 'docker-compose.yml',
      line: 5,
      value: '0.0.0.0:8080:80',
      basis: 'direct',
    });
  });

  it('a bare container port publishes on every interface too', () => {
    const inline = parseCompose([
      {
        manifest: 'compose.yaml',
        text: 'services:\n  api:\n    image: acme/api:1\n    ports:\n      - "3000"\n',
      },
    ]);
    expect(inline.records[0]?.reachability).toBe('internet');
    expect(inline.records[0]?.paths[0]?.evidence[0]?.note).toContain('random host port');
  });
});

describe('compose: a loopback binding is not internet-facing', () => {
  const admin = byName('admin');

  it('concludes cluster-level reach only', () => {
    expect(admin?.reachability).toBe('cluster');
    expect(admin?.paths.every((path) => path.to === 'cluster')).toBe(true);
  });

  it('says why, on the line of the binding', () => {
    expect(admin?.paths[0]?.evidence).toContainEqual(
      expect.objectContaining({ line: 19, value: '127.0.0.1:9000:9000' })
    );
  });

  it('reads the long syntax too', () => {
    const inline = parseCompose([
      {
        manifest: 'compose.yaml',
        text: 'services:\n  api:\n    image: acme/api:1\n    ports:\n      - target: 80\n        published: "8080"\n        host_ip: "::"\n',
      },
    ]);
    expect(inline.records[0]?.reachability).toBe('internet');
  });
});

describe('compose: a service with no published port is reachable only from the compose network', () => {
  const db = byName('db');

  it('concludes cluster reach, not none', () => {
    expect(db?.reachability).toBe('cluster');
    expect(db?.paths[0]?.evidence[0]?.field).toContain('ports');
  });

  it('does not call a named volume a host path', () => {
    expect(db?.risks.map((risk) => risk.kind)).not.toContain('host-path-mounted');
  });

  it('redacts a credential written into the file and keeps the fact that it is literal', () => {
    const risk = db?.risks.find((candidate) => candidate.kind === 'credential-in-manifest');
    expect(risk?.severity).toBe('high');
    expect(risk?.evidence.value).toBe('<redacted, 27 characters>');
    expect(JSON.stringify(parsed)).not.toContain('hunter2-not-a-real-password');
  });
});

describe('compose: privilege facts', () => {
  const agent = byName('agent');

  it('flags privileged, a root user and the Docker socket', () => {
    const kinds = agent?.risks.map((risk) => risk.kind) ?? [];
    expect(kinds).toContain('privileged');
    expect(kinds).toContain('root-user');
    expect(kinds).toContain('docker-socket-mounted');
  });

  it('marks the Docker socket as high, because a container with it controls the host', () => {
    const socket = agent?.risks.find((risk) => risk.kind === 'docker-socket-mounted');
    expect(socket?.severity).toBe('high');
    expect(socket?.evidence.value).toBe('/var/run/docker.sock:/var/run/docker.sock');
  });

  it('reads network_mode: host as reachable on every interface', () => {
    const inline = parseCompose([
      { manifest: 'compose.yaml', text: 'services:\n  api:\n    image: acme/api:1\n    network_mode: host\n' },
    ]);
    expect(inline.records[0]?.reachability).toBe('internet');
    expect(inline.records[0]?.risks.map((risk) => risk.kind)).toContain('host-network');
  });
});

describe('compose: a file that is not a compose file is reported, not guessed at', () => {
  it('skips one with no services mapping', () => {
    const inline = parseCompose([{ manifest: 'compose.yaml', text: 'version: "3"\nvolumes:\n  data:\n' }]);
    expect(inline.records).toEqual([]);
    expect(inline.skipped[0]?.reason).toContain('no `services` mapping');
  });
});

describe('compose: YAML anchors and merge keys keep their fields', () => {
  const parsed = parseCompose(fixtureFiles('compose-aliases'));

  it('reads a service written as an alias of an anchor', () => {
    const web = parsed.records.find((record) => record.name === 'web');
    expect(web?.reachability).toBe('internet');
    expect(web?.paths[0]?.evidence[0]?.value).toBe('0.0.0.0:8080:80');
    expect(web?.images).toEqual(['ghcr.io/acme/api:1.0.0']);
  });

  it('reads a service that inherits through a merge key', () => {
    const worker = parsed.records.find((record) => record.name === 'worker');
    expect(worker?.reachability).toBe('internet');
    expect(worker?.images).toEqual(['ghcr.io/acme/api:1.0.0']);
  });

  it('points the evidence at the line the value is written on, in the anchor', () => {
    const web = parsed.records.find((record) => record.name === 'web');
    expect(web?.paths[0]?.evidence[0]?.line).toBe(4);
  });
});

describe('compose: network_mode: none is deployed and unreachable', () => {
  const parsed = parseCompose(fixtureFiles('compose-network-none'));
  const batch = parsed.records[0];

  it('does not invent a cluster route', () => {
    expect(batch?.paths).toEqual([]);
    expect(batch?.reachability).toBe('none');
  });

  it('says why in the warnings', () => {
    expect(parsed.warnings.join(' ')).toContain('network_mode: none');
  });
});

describe('compose: an interpolation default never reaches the output', () => {
  const parsed = parseCompose(fixtureFiles('compose-secret-default'));

  it('redacts the whole value, default included', () => {
    const risk = parsed.records[0]?.risks.find((candidate) => candidate.kind === 'credential-in-manifest');
    expect(risk?.evidence.value).toMatch(/^<redacted, \d+ characters>$/);
    expect(risk?.evidence.note).toContain('default');
  });

  it('keeps the default out of every emitted field', () => {
    expect(JSON.stringify(parsed)).not.toContain('hunter2');
  });
});

describe('compose: a credential supplied through a merge key is still reported', () => {
  const file = [
    'x-creds: &creds',
    '  POSTGRES_PASSWORD: hunter2-not-a-real-password',
    '',
    'services:',
    '  db:',
    '    image: postgres:15-alpine',
    '    environment:',
    '      <<: *creds',
    '      POSTGRES_USER: arniko',
  ].join('\n');
  const parsed = parseCompose([{ manifest: 'compose.yaml', text: file }]);
  const db = parsed.records[0];

  it('reads the merged environment map', () => {
    const risk = db?.risks.find((candidate) => candidate.kind === 'credential-in-manifest');
    expect(risk?.evidence.field).toBe('services.db.environment.POSTGRES_PASSWORD');
    expect(risk?.evidence.line).toBe(2);
  });

  it('keeps its own keys beside the merged ones', () => {
    expect(db?.risks.some((risk) => risk.evidence.field.endsWith('POSTGRES_USER'))).toBe(false);
  });

  it('does not print the merged credential', () => {
    expect(JSON.stringify(parsed)).not.toContain('hunter2');
  });
});
