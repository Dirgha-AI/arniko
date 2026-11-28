/**
 * Dockerfiles: what they can and cannot say about exposure.
 *
 * A Dockerfile never makes a service internet-facing — `EXPOSE` documents a port
 * and publishes nothing — but it does state the user the container runs as, and a
 * container that runs as root is a privilege risk even when nothing publishes it.
 */

import { describe, expect, it } from 'vitest';
import { parseDockerfiles } from '../../src/context/dockerfile.js';
import { fixtureFiles } from './helpers.js';

describe('dockerfile: running as root is a privilege risk, not a network exposure', () => {
  const parsed = parseDockerfiles(fixtureFiles('dockerfile-root'));
  const file = parsed.buildFiles[0];

  it('flags the missing USER instruction', () => {
    expect(file?.user).toBeNull();
    const root = file?.risks.find((risk) => risk.kind === 'root-user');
    expect(root?.class).toBe('privilege');
    expect(root?.severity).toBe('medium');
    expect(root?.evidence.basis).toBe('inferred');
    expect(root?.evidence.note).toContain('root on most base images');
  });

  it('records EXPOSE as documentation and says it publishes nothing', () => {
    expect(file?.exposedPorts.map((entry) => entry.port)).toEqual(['8080', '9090']);
    expect(file?.exposedPorts[0]?.line).toBe(11);
  });

  it('finds a credential baked into a layer', () => {
    const secret = file?.risks.find((risk) => risk.kind === 'secret-in-image-env');
    expect(secret?.evidence).toMatchObject({ manifest: 'Dockerfile', line: 7 });
    expect(secret?.evidence.value).toBe('<redacted, 26 characters>');
    expect(JSON.stringify(parsed)).not.toContain('ghp_' + 'not_a_real_token_value');
  });
});

describe('dockerfile: only the final stage ships', () => {
  const text = [
    'FROM golang:1.23 AS build',
    'USER root',
    'ARG GITHUB_TOKEN',
    'RUN go build -o /app ./...',
    '',
    'FROM gcr.io/distroless/static',
    'COPY --from=build /app /app',
    'USER 65532:65532',
    'ENTRYPOINT ["/app"]',
  ].join('\n');
  const file = parseDockerfiles([{ manifest: 'Dockerfile', text }]).buildFiles[0];

  it('does not flag a build stage that runs as root when the final stage does not', () => {
    expect(file?.user).toMatchObject({ value: '65532:65532', root: false });
    expect(file?.risks.filter((risk) => risk.kind === 'root-user')).toEqual([]);
  });

  it('still flags a build argument, because the build history keeps it', () => {
    const arg = file?.risks.find((risk) => risk.kind === 'secret-in-build-arg');
    expect(arg?.evidence).toMatchObject({ line: 3, field: 'ARG GITHUB_TOKEN' });
    expect(arg?.severity).toBe('low');
  });
});

describe('dockerfile: explicit root is stated, not inferred', () => {
  const text = 'FROM ubuntu:24.04\nUSER root\nEXPOSE 22/tcp\n';
  const file = parseDockerfiles([{ manifest: 'Dockerfile', text }]).buildFiles[0];

  it('reads USER root on its own line', () => {
    const risk = file?.risks.find((candidate) => candidate.kind === 'root-user');
    expect(risk?.evidence).toMatchObject({ line: 2, value: 'root', basis: 'direct' });
  });

  it('keeps the protocol out of the exposed port', () => {
    expect(file?.exposedPorts[0]?.port).toBe('22');
  });
});

describe('dockerfile: continuation lines keep their instruction line number', () => {
  const text = ['FROM node:22 AS runtime', 'RUN npm install \\', '    --omit=dev', 'USER node'].join('\n');
  const file = parseDockerfiles([{ manifest: 'Dockerfile', text }]).buildFiles[0];

  it('does not mistake the continued RUN for a USER', () => {
    expect(file?.user).toMatchObject({ value: 'node', root: false });
  });
});

describe('dockerfile: a stage built from an earlier stage inherits its configuration', () => {
  const parsed = parseDockerfiles(fixtureFiles('dockerfile-derived'));
  const file = parsed.buildFiles[0];

  it('keeps the USER set in the parent stage', () => {
    expect(file?.user).toMatchObject({ value: 'node', root: false });
    expect(file?.risks.filter((risk) => risk.kind === 'root-user')).toEqual([]);
  });

  it('keeps the credential the parent stage sets in the final image', () => {
    const secret = file?.risks.find((risk) => risk.kind === 'secret-in-image-env');
    expect(secret?.evidence).toMatchObject({ line: 3, field: 'ENV API_TOKEN' });
  });

  it('keeps the documented port', () => {
    expect(file?.exposedPorts.map((entry) => entry.port)).toEqual(['8080']);
  });
});
