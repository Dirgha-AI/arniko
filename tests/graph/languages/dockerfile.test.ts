/**
 * Dockerfile language boundary (SEM-LANG-036).
 *
 * The claim this file checks is the declared infrastructure boundary: the
 * identity maps Dockerfile and Containerfile names and the `.dockerfile`
 * extension to the IaC reader, the maturity record claims parsing and nothing
 * executable, and a corpus proves instruction line identity plus explicit
 * unreadable and ignored-name states. It is not a claim to build or run
 * containers.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { frameworkOf } from '../../../src/iac/parse.js';
import { scanInfrastructure } from '../../../src/iac/index.js';

const repoRoot = fileURLToPath(new URL('../../../', import.meta.url));
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-dockerfile-'));
  dirs.push(root);
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  }
  return root;
}

afterEach(() => {
  while (dirs.length > 0) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe('the Dockerfile identity and maturity declaration', () => {
  it('maps Dockerfile and Containerfile names and the extension to the infrastructure reader', () => {
    const identity = languageIdentity('dockerfile');
    expect(identity?.id).toBe('dockerfile');
    expect(identity?.reader).toBe('infrastructure');
    expect(identity?.lang).toBeNull();
    expect(identity?.grammar).toBeNull();
    expect(identity?.extensions).toEqual(['.dockerfile']);
    expect(identity?.filenames).toEqual(['Dockerfile', 'Containerfile']);
    expect(languageIdentity('docker')?.id).toBe('dockerfile');
    for (const file of ['Dockerfile', 'app/Dockerfile.prod', 'Containerfile', 'Containerfile.dev', 'deploy/app.dockerfile']) {
      expect(identityForFile(file)?.id, file).toBe('dockerfile');
    }
    expect(identityForFile('dockerfile.yml')?.id).toBe('yaml');
    expect(identityForFile('Dockerfile.dockerignore')).toBeNull();
    expect(identityForFile('notes.txt')).toBeNull();
  });

  it('agrees with the IaC reader on which files are a Dockerfile', () => {
    for (const file of ['Dockerfile', 'app/Dockerfile.prod', 'Containerfile', 'Containerfile.dev', 'deploy/app.dockerfile']) {
      expect(frameworkOf(file, ''), file).toBe('dockerfile');
      expect(identityForFile(file)?.id, file).toBe('dockerfile');
    }
    expect(frameworkOf('dockerfile.yml', 'FROM node:20')).toBeNull();
    expect(frameworkOf('Dockerfile.dockerignore', 'FROM node:20')).toBeNull();
  });

  it('declares parsing only, with its limits named', () => {
    const status = languageStatus('dockerfile');
    expect(status?.maturity?.state).toBe('declared');
    expect(status?.maturity?.lifecycle).toBe('infrastructure');
    expect(status?.maturity?.capabilities).toEqual({
      parse: true,
      functions: false,
      classes: false,
      calls: false,
      imports: false,
      entries: false,
      sinks: false,
      sources: false,
      taint: false,
      crossFile: false,
    });
    expect(status?.undeclaredReason).toBeNull();
    const limits = status?.maturity?.limits.join(' ') ?? '';
    expect(limits).toContain('not a claim to build or execute containers');
    expect(limits).toContain('no instruction is unreadable');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/dockerfile.test.ts');
    expect(fs.existsSync(path.join(repoRoot, 'tests/graph/languages/dockerfile.test.ts'))).toBe(true);
    expect(languageReport().languages.find((language) => language.id === 'dockerfile')?.maturity).toBe('declared');
  });
});

describe('the Dockerfile corpus through the IaC reader', () => {
  it('reads the instruction sequence with its lines and fails the root-user and pipe-to-shell checks', () => {
    const root = workspace({
      Dockerfile: 'FROM node:20\nUSER root\nRUN curl http://example.com/install.sh | sh\n',
    });
    const result = scanInfrastructure({ target: root, framework: 'dockerfile' });
    expect(result.graph.sources).toEqual([{ path: 'Dockerfile', framework: 'dockerfile', resources: 1 }]);
    const [dockerfile] = result.graph.resources;
    expect(dockerfile?.framework).toBe('dockerfile');
    expect(dockerfile?.type).toBe('Dockerfile');
    expect(dockerfile?.address).toBe('Dockerfile:Dockerfile');
    expect(dockerfile?.line).toBe(1);
    const instructions = dockerfile?.config.instructions as Array<{ instruction: string; line: number }>;
    expect(instructions.map((entry) => `${entry.line}:${entry.instruction}`)).toEqual([
      '1:FROM',
      '2:USER',
      '3:RUN',
    ]);
    const failed = result.results.filter((entry) => entry.status === 'failed').map((entry) => entry.checkId);
    expect(failed).toContain('ARNIKO_DOCKER_LAST_USER_NOT_ROOT');
    expect(failed).toContain('ARNIKO_DOCKER_NO_CURL_PIPE_SHELL');
  });

  it('records a file with no instruction as unreadable, never compliant', () => {
    const root = workspace({ 'Dockerfile.empty': '# nothing here\n' });
    const result = scanInfrastructure({ target: root, framework: 'dockerfile' });
    expect(result.counts.resources).toBe(0);
    expect(result.graph.unreadable).toHaveLength(1);
    expect(result.graph.unreadable[0]).toEqual({
      path: 'Dockerfile.empty',
      framework: 'dockerfile',
      reason: 'no instruction in the file',
    });
  });

  it('does not read a YAML file named like a Dockerfile, or a dockerignore file', () => {
    const root = workspace({
      'dockerfile.yml': 'FROM node:20\n',
      'Dockerfile.dockerignore': 'FROM node:20\n',
    });
    const result = scanInfrastructure({ target: root, framework: 'dockerfile' });
    expect(result.graph.resources).toEqual([]);
    expect(result.graph.sources).toEqual([]);
    expect(result.graph.unreadable).toEqual([]);
  });
});
