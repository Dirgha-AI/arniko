/**
 * The licence gate as a section of the policy engine.
 *
 * The section is the licence policy's own vocabulary, so these cases are the
 * licence gate's decisions reached through `arniko.policy/1`: permissive passes,
 * a denied reference fails, an allowlisted copyleft passes, an unread licence
 * fails when the policy says review fails, and a dev-only copyleft warns. Each
 * names its exit code (0/1/2), because the exit code is the contract.
 *
 * The agreement case runs the same report through the engine and through
 * `arniko licenses` with one policy file, and asserts the two decisions are the
 * same one. The compatibility cases read a policy written before the section
 * existed and the standalone `arniko.license-policy/1` file, so neither stops
 * validating.
 */

import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { analyzeLicenses, type LicenseReport } from '../../src/compliance/license/analyze.js';
import { defaultLicensePolicy, parseLicensePolicy } from '../../src/compliance/license/policy.js';
import { readSbomFile } from '../../src/compliance/license/sbom-input.js';
import { handleLicensesCommand } from '../../src/compliance/license/cli.js';
import { evaluatePolicy, parsePolicy } from '../../src/policy/engine.js';
import { evaluateLicenses, readLicensePolicy } from '../../src/policy/licenses.js';
import { PolicyFileError, type Policy } from '../../src/policy/types.js';
import { documentOf, finding } from './helpers.js';

const NOW = new Date('2026-06-01T00:00:00.000Z');
const fixture = (name: string): string => fileURLToPath(new URL(`../fixtures/license/${name}`, import.meta.url));

interface ComponentSpec {
  name: string;
  licences: string[];
  scope?: 'runtime' | 'dev';
}

function reportFor(components: ComponentSpec[]): LicenseReport {
  return analyzeLicenses({
    root: { name: 'app', version: '1.0.0' },
    components: components.map((component) => ({
      purl: `pkg:npm/${component.name}@1.0.0`,
      name: component.name,
      version: '1.0.0',
      ecosystem: 'npm',
      source: 'package-lock.json',
      scope: component.scope ?? 'runtime',
      licences: component.licences,
    })),
    unresolved: [],
    unreadable: [],
    warnings: [],
  });
}

function unified(licenses?: unknown): Policy {
  const document: Record<string, unknown> = { schema: 'arniko.policy/1' };
  if (licenses !== undefined) document.licenses = licenses;
  return parsePolicy(JSON.stringify(document), 'policy.json');
}

describe('the licences section', () => {
  it('passes a permissive runtime tree', () => {
    const policy = unified({});
    const decision = evaluateLicenses(reportFor([{ name: 'mit', licences: ['MIT'] }]), {
      section: policy.licenses,
      policyPath: 'policy.json',
      now: NOW,
    });
    expect(decision.status).toBe('pass');
    expect(decision.exitCode).toBe(0);
    expect(decision.counts.allow).toBe(1);
  });

  it('fails a reference-only licence the policy refuses', () => {
    const policy = unified({ deny: ['LicenseRef-Proprietary'] });
    const decision = evaluateLicenses(
      reportFor([{ name: 'proprietary', licences: ['LicenseRef-Proprietary'] }]),
      { section: policy.licenses, policyPath: 'policy.json', now: NOW },
    );
    expect(decision.status).toBe('fail');
    expect(decision.exitCode).toBe(1);
    expect(decision.counts.deny).toBe(1);
    expect(decision.violations[0]?.reasons.join(' ')).toContain('deny list');
  });

  it('passes a copyleft component the policy allowlists', () => {
    const policy = unified({ allow: ['GPL-3.0-only'] });
    const decision = evaluateLicenses(reportFor([{ name: 'gpl', licences: ['GPL-3.0-only'] }]), {
      section: policy.licenses,
      policyPath: 'policy.json',
      now: NOW,
    });
    expect(decision.status).toBe('pass');
    expect(decision.exitCode).toBe(0);
    expect(decision.counts.allow).toBe(1);
  });

  it('fails an unknown licence when the policy fails on review', () => {
    const policy = unified({ failOnReview: true });
    const decision = evaluateLicenses(reportFor([{ name: 'odd', licences: ['Foobar-1.0'] }]), {
      section: policy.licenses,
      policyPath: 'policy.json',
      now: NOW,
    });
    expect(decision.status).toBe('fail');
    expect(decision.exitCode).toBe(1);
    expect(decision.counts.review).toBe(1);
  });

  it('warns about a dev-only copyleft without failing, as the gate documents', () => {
    const policy = unified({});
    const decision = evaluateLicenses(
      reportFor([{ name: 'gpl-dev', licences: ['GPL-3.0-only'], scope: 'dev' }]),
      { section: policy.licenses, policyPath: 'policy.json', now: NOW },
    );
    expect(decision.status).toBe('warn');
    expect(decision.exitCode).toBe(0);
    expect(decision.counts.review).toBe(1);
    expect(decision.outcomes[0]?.scope).toBe('dev');
  });

  it('carries every finding field the decision needs: component, licence and scope', () => {
    const policy = unified({ deny: ['AGPL-3.0-only'] });
    const decision = evaluateLicenses(
      reportFor([
        { name: 'agpl-runtime', licences: ['AGPL-3.0-only'] },
        { name: 'agpl-dev', licences: ['AGPL-3.0-only'], scope: 'dev' },
      ]),
      { section: policy.licenses, policyPath: 'policy.json', now: NOW },
    );
    expect(decision.outcomes.map((outcome) => `${outcome.component}:${outcome.scope}:${outcome.action}`)).toEqual([
      'agpl-dev:dev:deny',
      'agpl-runtime:runtime:deny',
    ]);
    expect(decision.status).toBe('fail');
    expect(decision.exitCode).toBe(1);
  });
});

describe('reading the section', () => {
  it('keeps a policy written before the section valid and gates exactly as before', () => {
    const policy = unified();
    expect(policy.licenses).toBeNull();

    const decision = evaluatePolicy({
      document: documentOf([finding({ severity: 'critical', file: 'src/app.ts' })]),
      policy,
      now: NOW,
    });
    expect(decision.exitCode).toBe(0);
    expect(decision.warnings.join(' ')).not.toContain('licenses section');
  });

  it('parses the section with the licence policy vocabulary and the rest of the policy unchanged', () => {
    const policy = parsePolicy(
      JSON.stringify({
        schema: 'arniko.policy/1',
        maxSeverity: 'high',
        licenses: {
          deny: ['AGPL-3.0-only'],
          allow: ['GPL-3.0-only'],
          failOnReview: true,
          includeDev: false,
        },
      }),
      'policy.json',
    );
    expect(policy.maxSeverity).toBe('high');
    expect(policy.licenses).toEqual({
      allow: ['GPL-3.0-only'],
      deny: ['AGPL-3.0-only'],
      review: [],
      boundaryExceptions: [],
      includeDev: false,
      failOnDev: false,
      failOnReview: true,
    });
  });

  it('refuses an unknown field in the section by the path the reader wrote', () => {
    expect(() => unified({ invent: [] })).toThrow(PolicyFileError);
    expect(() => unified({ invent: [] })).toThrow(/licenses\/invent: unknown field/);
  });

  it('refuses a section that is not an object', () => {
    expect(() => unified(['MIT'])).toThrow(/licenses: expected an object/);
  });

  it('warns that a findings check does not evaluate the section', () => {
    const decision = evaluatePolicy({
      document: documentOf([finding({ severity: 'low' })]),
      policy: unified({ deny: ['AGPL-3.0-only'] }),
      now: NOW,
    });
    expect(decision.exitCode).toBe(0);
    expect(decision.warnings.join(' ')).toContain('does not evaluate it');
  });

  it('still reads the standalone licence policy file', () => {
    const text = JSON.stringify({
      schema: 'arniko.license-policy/1',
      deny: ['AGPL-3.0-only'],
      failOnDev: true,
    });
    const source = readLicensePolicy(text, 'licence-policy.json');
    expect(source.schema).toBe('arniko.license-policy/1');
    expect(source.section).toEqual({
      allow: [],
      deny: ['AGPL-3.0-only'],
      review: [],
      boundaryExceptions: [],
      includeDev: true,
      failOnDev: true,
      failOnReview: false,
    });
    expect(parseLicensePolicy(text, 'licence-policy.json').deny).toEqual(['AGPL-3.0-only']);
  });

  it('reads a unified policy file and names the section it used', () => {
    const source = readLicensePolicy(
      JSON.stringify({ schema: 'arniko.policy/1', maxSeverity: 'high', licenses: { allow: ['GPL-3.0-only'] } }),
      'policy.json',
    );
    expect(source.schema).toBe('arniko.policy/1');
    expect(source.sectionPresent).toBe(true);
    expect(source.sectionPath).toBe('policy.json#licenses');
    expect(source.section?.allow).toEqual(['GPL-3.0-only']);
  });

  it('falls back to the built-in policy and says so when a unified file has no section', () => {
    const source = readLicensePolicy(JSON.stringify({ schema: 'arniko.policy/1' }), 'policy.json');
    expect(source.section).toBeNull();

    const decision = evaluateLicenses(reportFor([{ name: 'mit', licences: ['MIT'] }]), {
      section: source.section,
      policyPath: source.policyPath,
      now: NOW,
    });
    expect(decision.exitCode).toBe(0);
    expect(decision.warnings.join(' ')).toContain('states no licenses section');
  });

  it('refuses a file whose schema is neither shape, and says both are accepted', () => {
    expect(() => readLicensePolicy('{"schema":"arniko.policy/2"}', 'policy.json')).toThrow(
      /expected "arniko\.policy\/1" or "arniko\.license-policy\/1"/,
    );
  });
});

describe('policy and CLI agree', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('arniko licenses returns the engine decision for the same policy file', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arniko-policy-licence-'));
    try {
      const policyPath = join(directory, 'policy.json');
      await writeFile(
        policyPath,
        JSON.stringify({
          schema: 'arniko.policy/1',
          maxSeverity: 'high',
          licenses: { allow: ['GPL-3.0-only'], failOnReview: false },
        }),
        'utf8',
      );

      const report = analyzeLicenses(await readSbomFile(fixture('sbom-cyclonedx.json')));
      const source = readLicensePolicy(await readFile(policyPath, 'utf8'), policyPath);
      const engineDecision = evaluateLicenses(report, {
        section: source.section,
        policyPath: source.policyPath,
        sectionPath: source.sectionPath,
        now: NOW,
      });

      const out: string[] = [];
      const stdout = vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: string | Uint8Array) => {
        out.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
        return true;
      }) as typeof process.stdout.write);
      const code = await handleLicensesCommand(['--sbom', fixture('sbom-cyclonedx.json'), '--policy', policyPath, '--format', 'json']);
      stdout.mockRestore();

      const cli = JSON.parse(out.join('')) as {
        decision: { status: string; exitCode: number; counts: unknown; outcomes: Array<{ purl: string; action: string }> };
      };
      expect(code).toBe(engineDecision.exitCode);
      expect(cli.decision.status).toBe(engineDecision.status);
      expect(cli.decision.counts).toEqual(engineDecision.counts);
      expect(cli.decision.outcomes).toEqual(engineDecision.outcomes);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('the built-in constant is the policy a run with no file uses', () => {
    const decision = evaluateLicenses(reportFor([{ name: 'mit', licences: ['MIT'] }]), { now: NOW });
    expect(decision.policyPath).toBeNull();
    expect(defaultLicensePolicy().allow).toEqual([]);
    expect(decision.status).toBe('pass');
  });
});
