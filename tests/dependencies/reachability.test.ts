/**
 * Dependency reachability: the three states, and the rule that keeps `unknown`
 * from folding into `unreachable`.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { annotateDependencyReachability } from '../../src/dependencies/index.js';
import type { Ecosystem } from '../../src/dependencies/ecosystems.js';
import type { DependencyReachabilityInput } from '../../src/dependencies/reachability.js';

const roots: string[] = [];

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

async function makeTree(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'arniko-deps-reach-'));
  roots.push(root);
  for (const [path, content] of Object.entries(files)) {
    const full = join(root, path);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content);
  }
  return root;
}

function finding(name: string, ecosystem: Ecosystem = 'npm') {
  return {
    id: `CVE-2026-0001`,
    state: 'present',
    package: { ecosystem, name, version: '1.0.0', purl: `pkg:${ecosystem}/${name}@1.0.0` },
  };
}

function only<T>(items: readonly T[]): T {
  expect(items.length).toBe(1);
  return items[0] as T;
}

describe('annotateDependencyReachability', () => {
  it('reports reachable when an importing file exists and the predicate reaches it', async () => {
    const projectPath = await makeTree({
      'src/app.ts': "import { thing } from 'vuln-pkg';\nexport const value = thing();\n",
    });
    const input: DependencyReachabilityInput = {
      projectPath,
      isFileReachable: (file) => (file === 'src/app.ts' ? 'reachable' : 'unknown'),
    };
    const original = finding('vuln-pkg');
    const [annotated] = annotateDependencyReachability([original], input);
    expect(annotated?.reachability.state).toBe('reachable');
    expect(annotated?.reachability.reason).toContain('src/app.ts');
    expect(annotated?.reachability.provenance.length).toBeGreaterThan(0);
    // The finding's own state is untouched, and the input object is not mutated.
    expect(annotated?.state).toBe('present');
    expect('reachability' in original).toBe(false);
  });

  it('reports unreachable only when every importing file is unreachable', async () => {
    const projectPath = await makeTree({
      'src/a.ts': "import 'vuln-pkg';\n",
      'src/b.js': "const pkg = require('vuln-pkg');\n",
    });
    const seen: string[] = [];
    const result = annotateDependencyReachability([finding('vuln-pkg')], {
      projectPath,
      isFileReachable: (file) => {
        seen.push(file);
        return 'unreachable';
      },
    });
    const annotated = only(result).reachability;
    expect(annotated.state).toBe('unreachable');
    expect(annotated.reason).toContain('2 importing file(s)');
    expect(seen).toEqual(['src/a.ts', 'src/b.js']);
  });

  it('returns unknown, never unreachable, when any importing file is unknown', async () => {
    const projectPath = await makeTree({
      'src/a.ts': "import 'vuln-pkg';\n",
      'src/b.ts': "import 'vuln-pkg';\n",
    });
    const result = annotateDependencyReachability([finding('vuln-pkg')], {
      projectPath,
      isFileReachable: (file) => (file === 'src/a.ts' ? 'unreachable' : 'unknown'),
    });
    expect(only(result).reachability.state).toBe('unknown');
  });

  it('returns unknown when no predicate is supplied, even with an importer present', async () => {
    const projectPath = await makeTree({ 'src/app.ts': "import 'vuln-pkg';\n" });
    const result = annotateDependencyReachability([finding('vuln-pkg')], { projectPath });
    const annotated = only(result).reachability;
    expect(annotated.state).toBe('unknown');
    expect(annotated.reason).toMatch(/no reachability predicate/i);
  });

  it('returns unknown when the predicate throws, never unreachable', async () => {
    const projectPath = await makeTree({ 'src/app.ts': "import 'vuln-pkg';\n" });
    const result = annotateDependencyReachability([finding('vuln-pkg')], {
      projectPath,
      isFileReachable: () => {
        throw new Error('graph offline');
      },
    });
    const annotated = only(result).reachability;
    expect(annotated.state).toBe('unknown');
    expect(annotated.reason).toContain('graph offline');
  });

  it('returns unknown when the package has no importer', async () => {
    const projectPath = await makeTree({ 'src/app.ts': "import 'other-pkg';\n" });
    const result = annotateDependencyReachability([finding('vuln-pkg')], {
      projectPath,
      isFileReachable: () => 'reachable',
    });
    const annotated = only(result).reachability;
    expect(annotated.state).toBe('unknown');
    expect(annotated.reason).toMatch(/no source file/i);
  });

  it('is deterministic across repeated calls and file discovery order', async () => {
    const projectPath = await makeTree({
      'src/z.ts': "import 'vuln-pkg';\n",
      'src/a.ts': "import 'vuln-pkg';\n",
      'src/nested/m.ts': "import 'vuln-pkg';\n",
    });
    const input: DependencyReachabilityInput = {
      projectPath,
      isFileReachable: (file) => (file === 'src/z.ts' ? 'unknown' : 'unreachable'),
    };
    const first = annotateDependencyReachability([finding('vuln-pkg')], input);
    const second = annotateDependencyReachability([finding('vuln-pkg')], input);
    expect(first).toEqual(second);
    expect(first).toEqual(
      annotateDependencyReachability([finding('vuln-pkg')], {
        projectPath,
        isFileReachable: (file) => (file === 'src/z.ts' ? 'unknown' : 'unreachable'),
      }),
    );
  });

  it('matches npm subpaths, Python modules, Go module paths and Rust crate names', async () => {
    const projectPath = await makeTree({
      'web/app.ts': "import { x } from '@scope/pkg/subpath';\n",
      'py/app.py': 'import requests\nfrom zope.interface import implementer\n',
      'go/main.go': 'package main\nimport (\n\t"github.com/foo/bar/sub"\n)\n',
      'rs/lib.rs': 'use serde_json::Value;\n',
    });
    const result = annotateDependencyReachability(
      [
        finding('@scope/pkg', 'npm'),
        finding('Requests', 'PyPI'),
        finding('zope.interface', 'PyPI'),
        finding('github.com/foo/bar', 'Go'),
        finding('serde-json', 'crates.io'),
      ],
      { projectPath, isFileReachable: () => 'reachable' },
    );
    expect(result.map((entry) => entry.reachability.state)).toEqual([
      'reachable',
      'reachable',
      'reachable',
      'reachable',
      'reachable',
    ]);
  });

  it('treats a missing project path as unknown rather than unreachable', () => {
    const result = annotateDependencyReachability([finding('vuln-pkg')], {
      isFileReachable: () => 'unreachable',
    });
    const annotated = only(result).reachability;
    expect(annotated.state).toBe('unknown');
    expect(annotated.reason).toMatch(/no project path/i);
  });
});
