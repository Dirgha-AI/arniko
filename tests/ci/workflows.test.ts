/**
 * The repository's own workflows are part of the attack surface.
 *
 * A workflow runs with a token and a checkout of attacker-controlled code, so
 * the properties below are not style: a persisted credential turns a compromised
 * dependency into a push, a mutable action tag lets the action's author change
 * what runs without a commit here, and an unlocked install can resolve a
 * different dependency tree than the one that was reviewed.
 *
 * The test reads the workflow files as data. It is deliberately independent of
 * the YAML formatting, so reformatting a workflow does not silently disable it.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const WORKFLOW_DIRECTORIES = ['.github/workflows', '.forgejo/workflows', '.gitea/workflows'];

/** `dtolnay/rust-toolchain` names the Rust channel in its ref, so a SHA pin would change what it installs. */
const REF_PINNED_ONLY = new Set(['dtolnay/rust-toolchain@stable']);

interface Workflow {
  file: string;
  text: string;
  document: Record<string, unknown>;
}

function workflows(): Workflow[] {
  const found: Workflow[] = [];
  for (const directory of WORKFLOW_DIRECTORIES) {
    const absolute = join(repoRoot, directory);
    let names: string[];
    try {
      names = readdirSync(absolute).filter((name) => name.endsWith('.yml') || name.endsWith('.yaml'));
    } catch {
      continue;
    }
    for (const name of names.sort()) {
      const file = join(directory, name);
      const text = readFileSync(join(repoRoot, file), 'utf8');
      found.push({
        file,
        text,
        document: (parse(text) ?? {}) as Record<string, unknown>,
      });
    }
  }
  return found;
}

interface Step {
  uses?: unknown;
  with?: Record<string, unknown>;
  run?: unknown;
}

function steps(document: Record<string, unknown>): Array<Step & { job: string }> {
  const jobs = (document.jobs ?? {}) as Record<string, { steps?: unknown }>;
  const found: Array<Step & { job: string }> = [];
  for (const [job, definition] of Object.entries(jobs)) {
    if (!Array.isArray(definition.steps)) continue;
    for (const step of definition.steps as Step[]) found.push({ ...step, job });
  }
  return found;
}

/** Every `permissions:` map in the document, at workflow or job level. */
function permissionMaps(value: unknown, into: Record<string, unknown>[] = []): Record<string, unknown>[] {
  if (value === null || typeof value !== 'object') return into;
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (key === 'permissions') {
      if (child === 'read-all') into.push({ contents: 'read' });
      else if (child !== null && typeof child === 'object') into.push(child as Record<string, unknown>);
    }
    permissionMaps(child, into);
  }
  return into;
}

const all = workflows();

describe('the repository workflows', () => {
  it('are actually found', () => {
    expect(all.length).toBeGreaterThanOrEqual(4);
  });

  it('never ask for a writable token', () => {
    for (const workflow of all) {
      const maps = permissionMaps(workflow.document);
      expect(maps.length, `${workflow.file} declares no permissions, so the token keeps its default`).toBeGreaterThan(0);
      for (const map of maps) {
        expect(map.contents, `${workflow.file} does not grant contents: read`).toBe('read');
        for (const [scope, level] of Object.entries(map)) {
          expect(level, `${workflow.file} grants ${scope}: ${String(level)}`).not.toBe('write');
        }
      }
    }
  });

  it('does not leave credentials in the checkout', () => {
    for (const workflow of all) {
      for (const step of steps(workflow.document)) {
        if (typeof step.uses !== 'string' || !step.uses.startsWith('actions/checkout')) continue;
        expect(
          step.with?.['persist-credentials'],
          `${workflow.file} (${step.job}) persists the token after checkout`,
        ).toBe(false);
      }
    }
  });

  it('pins every action to a commit, except the one whose ref names the Rust channel', () => {
    for (const workflow of all) {
      for (const step of steps(workflow.document)) {
        if (typeof step.uses !== 'string') continue;
        const action = step.uses;
        if (action.startsWith('./') || REF_PINNED_ONLY.has(action)) continue;
        const reference = action.slice(action.lastIndexOf('@') + 1);
        expect(reference, `${workflow.file} (${step.job}) runs ${action}, whose ref can move`).toMatch(/^[0-9a-f]{40}$/);
      }
    }
  });

  it('installs from the committed lockfile', () => {
    for (const workflow of all) {
      for (const step of steps(workflow.document)) {
        if (typeof step.run !== 'string') continue;
        for (const line of step.run.split(/\r?\n/)) {
          if (/\bpnpm\s+(?:install|i)\b/.test(line)) {
            expect(line, `${workflow.file} (${step.job}) runs '${line.trim()}' without --frozen-lockfile`).toContain(
              '--frozen-lockfile',
            );
          }
          // A bare `npm install` resolves the manifest; an install of a named
          // tarball does not read the repository's dependency graph.
          if (/\bnpm\s+install\s*(?:$|[|&;])/.test(line.trim())) {
            expect.fail(`${workflow.file} (${step.job}) runs '${line.trim()}', which ignores the lockfile`);
          }
        }
      }
    }
  });

  it('does not run with a pull request target token', () => {
    for (const workflow of all) {
      expect(workflow.text).not.toContain('pull_request_target');
    }
  });
});
