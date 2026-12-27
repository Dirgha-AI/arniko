/**
 * The conformance annex: every clause is met, not met, not applicable or not
 * evidenced, and an absent answer cannot read as a good one.
 *
 * These tests are written against the failure the product keeps shipping: a
 * document answering "met" on evidence nobody produced. Each one below fails if
 * the annex can mark a clause met while a scanner was skipped, a finding was
 * unknown, an artefact was missing or the clause is a process obligation no
 * scanner observes.
 */

import { describe, expect, it } from 'vitest';
import { CAPABILITIES } from '../../src/capabilities/registry.js';
import { CONTROL_MAPPINGS } from '../../src/compliance/control-mappings.js';
import {
  ANNEX_CLAUSES,
  ANNEX_FRAMEWORKS,
  ANNEX_FRAMEWORK_LABELS,
  ANNEX_DISCLAIMER,
  CLAUSE_STATUSES,
  CLAUSE_STATUS_MEANING,
  CONFORMANCE_ANNEX_SCHEMA,
  annexMappingKeys,
  buildConformanceAnnex,
  renderAnnexMarkdown,
  renderAnnexSummary,
  type AnnexSbomInput,
  type ConformanceAnnex,
} from '../../src/compliance/annex/index.js';
import { CYCLONEDX_SPEC_VERSION, ingestSbom, inventoryCoverage, renderCycloneDx } from '../../src/compliance/sbom/index.js';
import type { SbomInventory } from '../../src/compliance/sbom/types.js';
import { canonicalJson } from '../../src/contract/canonical.js';
import { normaliseScan, type ContractFindingInput } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { FINDINGS, SCANNERS, baseInput, documentForState } from '../contract/fixtures.js';

const PINNED = '2026-12-25T00:00:00.000Z';
const DIGEST = `sha256:${'a'.repeat(64)}`;

function fixtureDocument(): Promise<ContractDocument> {
  return normaliseScan(baseInput(), new JudgementProtocol());
}

function cleanDocument(): Promise<ContractDocument> {
  return normaliseScan(
    baseInput({
      findings: [],
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 100, findings: 0 },
        { tool: 'betterleaks', status: 'completed', durationMs: 100, findings: 0 },
        { tool: 'trivy', status: 'completed', durationMs: 100, findings: 0 },
        { tool: 'arniko-iac', status: 'completed', durationMs: 100, findings: 0 },
      ],
    }),
    new JudgementProtocol(),
  );
}

function sbomInput(overrides: Partial<SbomInventory> = {}): AnnexSbomInput {
  const fields: Omit<SbomInventory, 'coverage'> = {
    root: { name: 'demo', version: '1.0.0', purl: 'pkg:npm/demo@1.0.0', ecosystem: 'npm' },
    direct: ['pkg:npm/left-pad@1.3.0'],
    packages: [
      {
        name: 'left-pad',
        version: '1.3.0',
        purl: 'pkg:npm/left-pad@1.3.0',
        ecosystem: 'npm',
        licences: ['MIT'],
        hashes: [{ alg: 'SHA-256', content: 'a'.repeat(64) }],
        scope: 'required',
        dependsOn: [],
        source: 'package-lock.json',
        foundBy: 'npm:package-lock',
      },
    ],
    unresolved: [],
    sources: [{ file: 'package-lock.json', ecosystem: 'npm', status: 'read', packages: 1 }],
    warnings: [],
    ...overrides,
  };
  const inventory: SbomInventory = { ...fields, coverage: inventoryCoverage(fields) };
  const document = renderCycloneDx(inventory, { timestamp: new Date(PINNED) });
  const ingested = ingestSbom(document);
  return {
    source: 'bom.cdx.json',
    format: 'cyclonedx',
    specVersion: CYCLONEDX_SPEC_VERSION,
    document,
    inventory: ingested,
  };
}

function clause(annex: ConformanceAnnex, framework: string, id: string) {
  const section = annex.frameworks.find((entry) => entry.framework === framework);
  const found = section?.clauses.find((entry) => entry.clause.id === id);
  if (!found) throw new Error(`no clause ${framework}/${id}`);
  return found;
}

describe('the clause tables', () => {
  it('covers every IEC 62443 control the mapping table emits, in both directions', () => {
    const emitted = new Set<string>();
    for (const mapping of CONTROL_MAPPINGS) {
      for (const control of mapping.controls.iec62443) emitted.add(control);
    }
    const defined = new Set(ANNEX_CLAUSES.iec62443.map((entry) => entry.id));
    expect([...defined].sort()).toEqual([...emitted].sort());
    for (const entry of ANNEX_CLAUSES.iec62443) {
      expect(entry.mappingKeys.length, `${entry.id} has no mapping key`).toBeGreaterThan(0);
      expect(entry.source).toMatch(/^https:\/\//);
    }
  });

  it('uses only mapping keys the control table knows, so the lookup can match them', () => {
    const known = new Set(CONTROL_MAPPINGS.map((mapping) => mapping.key));
    for (const key of annexMappingKeys()) {
      expect(known.has(key), `mapping key ${key} is not in CONTROL_MAPPINGS`).toBe(true);
    }
  });

  it('names only capabilities the registry defines', () => {
    const known = new Set<string>(CAPABILITIES);
    for (const framework of ANNEX_FRAMEWORKS) {
      for (const entry of ANNEX_CLAUSES[framework]) {
        for (const capability of entry.capabilities) {
          expect(known.has(capability), `${entry.id} names unknown capability ${capability}`).toBe(true);
        }
      }
    }
  });

  it('gives every clause an id, a title, a source and a rationale, and every kind its required field', () => {
    const ids = new Set<string>();
    for (const framework of ANNEX_FRAMEWORKS) {
      expect(ANNEX_FRAMEWORK_LABELS[framework].length).toBeGreaterThan(10);
      for (const entry of ANNEX_CLAUSES[framework]) {
        expect(ids.has(entry.id), `duplicate clause id ${entry.id}`).toBe(false);
        ids.add(entry.id);
        expect(entry.title.length).toBeGreaterThan(5);
        expect(entry.source).toMatch(/^https:\/\//);
        expect(entry.rationale.length).toBeGreaterThan(10);
        if (entry.kind === 'process') {
          expect(entry.reason, `${entry.id} is a process clause with no reason`).toBeTruthy();
          expect(entry.capabilities).toEqual([]);
        }
        if (entry.kind === 'artefact') {
          expect(entry.artefact, `${entry.id} is an artefact clause with no artefact`).toBeTruthy();
        }
        if (entry.kind === 'finding') {
          expect(entry.capabilities.length, `${entry.id} has no evidence capability`).toBeGreaterThan(0);
          expect(entry.mappingKeys.length, `${entry.id} has no mapping key`).toBeGreaterThan(0);
        }
      }
    }
  });

  it('carries the three instruments the brief names', () => {
    expect(ANNEX_CLAUSES.iec62443.some((entry) => entry.id === '62443-4-2 CR 3.5')).toBe(true);
    expect(ANNEX_CLAUSES.machinery.some((entry) => entry.id === 'MR Annex III 1.1.9(3)')).toBe(true);
    expect(ANNEX_CLAUSES.machinery.some((entry) => entry.id === 'MR Annex III 1.2.1(a)')).toBe(true);
    expect(ANNEX_CLAUSES.cra.some((entry) => entry.id === 'CRA Art. 14(2)(a)')).toBe(true);
    expect(ANNEX_CLAUSES.cra.some((entry) => entry.id === 'CRA Annex I Part II(1)')).toBe(true);
    expect(ANNEX_CLAUSES.cra.some((entry) => entry.id === 'CRA Annex I Part I(2)(a)')).toBe(true);
  });
});

describe('building the annex', () => {
  it('reports the coverage, the reachability split and the unmapped list from the document', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), { generatedAt: PINNED });
    expect(annex.schema).toBe(CONFORMANCE_ANNEX_SCHEMA);
    expect(annex.generatedAt).toBe(PINNED);
    expect(annex.coverage.requested).toBe(4);
    expect(annex.coverage.completed).toBe(2);
    expect(annex.coverage.failed).toBe(1);
    expect(annex.coverage.skipped).toBe(1);
    expect(annex.coverage.complete).toBe(false);
    expect(annex.coverage.scanners.find((scanner) => scanner.id === 'trivy')?.skipReason).toBe('binary_missing');
    expect(annex.coverage.scanners.find((scanner) => scanner.id === 'bandit')?.status).toBe('failed');

    expect(annex.findings.total).toBe(3);
    expect(annex.findings.reachability).toMatchObject({
      exploitable: 0,
      reachable: 0,
      present: 3,
      unreachable: 0,
      not_applicable: 0,
      unknown: 0,
      open: 3,
      notOpen: 0,
    });
    expect(annex.findings.unmapped).toEqual([]);
    expect(annex.sbom.present).toBe(false);
    expect(annex.artefacts.sbom.status).toBe('not_evidenced');
    expect(annex.artefacts.container.status).toBe('not_applicable');
    expect(annex.container.digest).toBeNull();
  });

  it('marks a clause with an open finding not_met and lists the finding with its rule and location', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), { generatedAt: PINNED });
    const sql = clause(annex, 'iec62443', '62443-4-2 CR 3.5');
    expect(sql.status).toBe('not_met');
    expect(sql.findings).toHaveLength(1);
    expect(sql.findings[0]).toMatchObject({
      scanner: 'opengrep',
      rule: 'python.lang.security.audit.sqli',
      location: 'src/db.ts:12',
      state: 'present',
      matchedOn: 'CWE-89',
    });
    expect(sql.reason).toContain('1 open finding');
    expect(sql.evidence.some((pointer) => pointer.includes('src/db.ts:12'))).toBe(true);

    expect(clause(annex, 'iec62443', '62443-4-2 CR 4.3').status).toBe('not_met');
    expect(clause(annex, 'iec62443', '62443-4-2 CR 1.5').status).toBe('not_met');
    expect(clause(annex, 'machinery', 'MR Annex III 1.1.9(1)').status).toBe('not_met');
    expect(clause(annex, 'machinery', 'MR Annex III 1.2.1(a)').status).toBe('not_met');
    expect(clause(annex, 'cra', 'CRA Annex I Part I(2)(a)').status).toBe('not_met');
    expect(clause(annex, 'cra', 'CRA Annex I Part I(2)(d)').status).toBe('not_met');
  });

  it('never marks a clause met when a scanner that produces its evidence failed or was skipped', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), { generatedAt: PINNED });
    // sast had a failed contributor (bandit), so a clause with no open finding is not evidenced.
    const confidentiality = clause(annex, 'iec62443', '62443-4-2 CR 4.1');
    expect(confidentiality.status).toBe('not_evidenced');
    expect(confidentiality.reason).toContain('sast error');
    // sca was skipped (trivy), so the component inventory is not evidenced.
    const inventory = clause(annex, 'iec62443', '62443-4-2 CR 7.8');
    expect(inventory.status).toBe('not_evidenced');
    expect(inventory.reason).toContain('sca binary_missing');
    // iac was not requested at all.
    const configuration = clause(annex, 'iec62443', '62443-4-2 CR 7.6');
    expect(configuration.status).toBe('not_evidenced');
    expect(configuration.reason).toContain('iac not in scope');
  });

  it('marks a clause met only when every evidence capability completed and no open finding maps to it', async () => {
    const annex = buildConformanceAnnex(await cleanDocument(), {
      generatedAt: PINNED,
      sbom: sbomInput(),
      container: { reference: 'arniko:ci', digest: DIGEST, source: 'flag', reason: null },
    });
    expect(annex.coverage.complete).toBe(true);
    expect(clause(annex, 'iec62443', '62443-4-2 CR 3.5').status).toBe('met');
    expect(clause(annex, 'iec62443', '62443-4-2 CR 7.8').status).toBe('met');
    expect(clause(annex, 'iec62443', '62443-4-2 CR 7.6').status).toBe('met');
    expect(clause(annex, 'machinery', 'MR Annex III 1.1.9(1)').status).toBe('met');
    expect(clause(annex, 'machinery', 'MR Annex III 1.1.9(4)').status).toBe('met');
    expect(clause(annex, 'cra', 'CRA Annex I Part I(2)(a)').status).toBe('met');
    expect(clause(annex, 'cra', 'CRA Annex I Part II(1)').status).toBe('met');
    expect(clause(annex, 'cra', 'CRA Annex I Part II(3)').status).toBe('met');
    expect(annex.artefacts.sbom.status).toBe('met');
    expect(annex.artefacts.container.status).toBe('met');
    // supply_chain was not requested, so the clauses that need it stay not evidenced.
    expect(clause(annex, 'iec62443', '62443-4-2 CR 3.2').status).toBe('not_evidenced');
    expect(clause(annex, 'iec62443', '62443-4-2 CR 3.2').reason).toContain('supply_chain not in scope');
    expect(clause(annex, 'cra', 'CRA Annex I Part I(2)(f)').status).toBe('not_evidenced');
  });

  it('does not mark the component inventory met without an SBOM, even when sca completed', async () => {
    const annex = buildConformanceAnnex(await cleanDocument(), { generatedAt: PINNED });
    const inventory = clause(annex, 'iec62443', '62443-4-2 CR 7.8');
    expect(inventory.status).toBe('not_evidenced');
    expect(inventory.reason).toContain('SBOM artefact is not complete');
  });

  it('does not mark an artefact clause met when a scanner capability it names was not requested', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [],
        scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 100, findings: 0 }],
      }),
      new JudgementProtocol(),
    );
    const annex = buildConformanceAnnex(document, { generatedAt: PINNED, sbom: sbomInput() });
    expect(annex.coverage.complete).toBe(true);
    expect(annex.artefacts.sbom.status).toBe('met');
    // The SBOM is the evidence for the inventory clause; it names no scanner capability.
    expect(clause(annex, 'machinery', 'MR Annex III 1.1.9(4)').status).toBe('met');
    // The vulnerability identification and test clauses name sca (and more), which was not requested.
    const identify = clause(annex, 'cra', 'CRA Annex I Part II(1)');
    expect(identify.status).toBe('not_evidenced');
    expect(identify.reason).toContain('sca not in scope');
    const tests = clause(annex, 'cra', 'CRA Annex I Part II(3)');
    expect(tests.status).toBe('not_evidenced');
    expect(tests.reason).toContain('sca not in scope');
    expect(tests.reason).toContain('secrets not in scope');
  });

  it('does not mark an artefact clause met when a named capability was skipped', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), { generatedAt: PINNED, sbom: sbomInput() });
    const identify = clause(annex, 'cra', 'CRA Annex I Part II(1)');
    expect(identify.status).toBe('not_evidenced');
    expect(identify.reason).toContain('sca binary_missing');
  });

  it('keeps finding titles on one line in Markdown bullets', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [{ ...(FINDINGS[0] as ContractFindingInput), title: 'SQL injection\nsecond line' }],
      }),
      new JudgementProtocol(),
    );
    const annex = buildConformanceAnnex(document, { generatedAt: PINNED });
    const markdown = renderAnnexMarkdown(annex);
    expect(markdown).toContain('SQL injection second line');
    expect(markdown).not.toContain('SQL injection\nsecond line');
  });

  it('marks process obligations not_evidenced with the reason, never met', async () => {
    const annex = buildConformanceAnnex(await cleanDocument(), {
      generatedAt: PINNED,
      sbom: sbomInput(),
      container: { reference: 'arniko:ci', digest: DIGEST, source: 'flag', reason: null },
    });
    for (const id of ['CRA Art. 14(1)', 'CRA Art. 14(2)(a)', 'CRA Art. 14(2)(b)', 'CRA Art. 14(2)(c)', 'CRA Art. 14(3)', 'CRA Art. 14(4)(a)', 'CRA Art. 14(4)(b)', 'CRA Art. 14(4)(c)']) {
      const entry = clause(annex, 'cra', id);
      expect(entry.status, id).toBe('not_evidenced');
      expect(entry.reason.length, id).toBeGreaterThan(20);
    }
    const hardware = clause(annex, 'machinery', 'MR Annex III 1.1.9(2)');
    expect(hardware.status).toBe('not_evidenced');
    expect(hardware.reason).toContain('hardware');
  });

  it('does not mark a clause met when a mapped finding has state unknown', async () => {
    const annex = buildConformanceAnnex(await documentForState('unknown'), { generatedAt: PINNED });
    const sql = clause(annex, 'iec62443', '62443-4-2 CR 3.5');
    expect(sql.status).toBe('not_evidenced');
    expect(sql.reason).toContain('state unknown');
    expect(annex.findings.reachability.unknown).toBe(1);
    expect(annex.findings.reachability.open).toBe(0);
  });

  it('marks a clause met with an unreachable finding listed as not open, and not_met when reachable or exploitable', async () => {
    const unreachable = buildConformanceAnnex(await documentForState('unreachable'), { generatedAt: PINNED });
    const sql = clause(unreachable, 'iec62443', '62443-4-2 CR 3.5');
    expect(sql.status).toBe('met');
    expect(sql.findings).toHaveLength(1);
    expect(sql.findings[0]?.state).toBe('unreachable');
    expect(sql.reason).toContain('not open');
    expect(unreachable.findings.reachability).toMatchObject({ unreachable: 1, open: 0, notOpen: 1 });

    for (const state of ['reachable', 'exploitable'] as const) {
      const annex = buildConformanceAnnex(await documentForState(state), { generatedAt: PINNED });
      expect(clause(annex, 'iec62443', '62443-4-2 CR 3.5').status, state).toBe('not_met');
      expect(annex.findings.reachability.open, state).toBe(1);
    }
  });

  it('lists a finding the table does not cover as unmapped with the keys the lookup tried', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [
          {
            tool: 'custom-scanner',
            severity: 'medium',
            title: 'Unmapped rule',
            description: 'No entry covers this',
            message: 'Unmapped rule: No entry covers this',
            file: 'src/odd.ts',
            line: 7,
            ruleId: 'custom.rule.without.mapping',
            cwe: 'CWE-9999',
          },
        ],
        scanners: [{ tool: 'custom-scanner', status: 'completed', durationMs: 10, findings: 1 }],
      }),
      new JudgementProtocol(),
    );
    const annex = buildConformanceAnnex(document, { generatedAt: PINNED });
    expect(annex.findings.total).toBe(1);
    expect(annex.findings.unmapped).toHaveLength(1);
    expect(annex.findings.unmapped[0]).toMatchObject({
      title: 'Unmapped rule',
      keysTried: ['CWE-9999', 'custom.rule.without.mapping', 'custom-scanner'],
      reason: 'no_control_mapping',
    });
    for (const section of annex.frameworks) {
      for (const entry of section.clauses) expect(entry.findings).toEqual([]);
    }
    expect(annex.limits.some((limit) => limit.includes('no entry in the mapping table'))).toBe(true);
  });

  it('accounts for every finding: mapped to at least one clause or listed as unmapped', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), { generatedAt: PINNED });
    const mappedIds = new Set<string>();
    for (const section of annex.frameworks) {
      for (const entry of section.clauses) {
        for (const finding of entry.findings) mappedIds.add(finding.id);
      }
    }
    const unmappedIds = new Set(annex.findings.unmapped.map((finding) => finding.id));
    for (const finding of (await fixtureDocument()).findings) {
      expect(mappedIds.has(finding.id) || unmappedIds.has(finding.id), finding.id).toBe(true);
    }
    expect(mappedIds.size + unmappedIds.size).toBe(annex.findings.total);
  });

  it('marks the SBOM clauses not_evidenced when the SBOM has an unreadable source or an unresolved dependency', async () => {
    const unreadable = buildConformanceAnnex(await cleanDocument(), {
      generatedAt: PINNED,
      sbom: sbomInput({
        sources: [
          { file: 'package-lock.json', ecosystem: 'npm', status: 'read', packages: 1 },
          { file: 'Cargo.lock', ecosystem: 'cargo', status: 'unreadable', packages: 0, detail: 'bad lockfile' },
        ],
      }),
    });
    expect(unreadable.artefacts.sbom.status).toBe('not_evidenced');
    expect(unreadable.artefacts.sbom.reason).toContain('Cargo.lock');
    expect(clause(unreadable, 'cra', 'CRA Annex I Part II(1)').status).toBe('not_evidenced');
    expect(clause(unreadable, 'machinery', 'MR Annex III 1.1.9(4)').status).toBe('not_evidenced');

    const unresolved = buildConformanceAnnex(await cleanDocument(), {
      generatedAt: PINNED,
      sbom: sbomInput({
        unresolved: [
          {
            name: 'unpinned',
            ecosystem: 'npm',
            source: 'package.json',
            reason: 'unpinned_version',
            detail: '^1.0.0',
          },
        ],
      }),
    });
    expect(unresolved.artefacts.sbom.status).toBe('not_evidenced');
    expect(unresolved.artefacts.sbom.reason).toContain('unpinned');
    expect(clause(unresolved, 'cra', 'CRA Annex I Part II(1)').status).toBe('not_evidenced');
  });

  it('marks the SBOM clauses not_applicable when the target has no manifest, and not_evidenced when an SBOM is merely absent', async () => {
    const notApplicable = buildConformanceAnnex(await cleanDocument(), {
      generatedAt: PINNED,
      sbom: null,
      sbomReason: 'no manifest or lockfile in the target',
      sbomApplicable: false,
    });
    expect(notApplicable.artefacts.sbom.status).toBe('not_applicable');
    expect(clause(notApplicable, 'cra', 'CRA Annex I Part II(1)').status).toBe('not_applicable');
    expect(clause(notApplicable, 'machinery', 'MR Annex III 1.1.9(4)').status).toBe('not_applicable');

    const absent = buildConformanceAnnex(await cleanDocument(), {
      generatedAt: PINNED,
      sbom: null,
      sbomReason: 'no SBOM was supplied',
    });
    expect(absent.artefacts.sbom.status).toBe('not_evidenced');
    expect(clause(absent, 'cra', 'CRA Annex I Part II(1)').status).toBe('not_evidenced');
  });

  it('marks the container digest not_evidenced when an image is named without a digest', async () => {
    const annex = buildConformanceAnnex(await cleanDocument(), {
      generatedAt: PINNED,
      container: {
        reference: 'arniko:ci',
        digest: null,
        source: null,
        reason: 'image arniko:ci was named but no digest was supplied',
      },
    });
    expect(annex.artefacts.container.status).toBe('not_evidenced');
    expect(annex.artefacts.container.reason).toContain('no digest was supplied');
  });

  it('reports only the frameworks named, and refuses one it does not know', async () => {
    const document = await cleanDocument();
    const annex = buildConformanceAnnex(document, { generatedAt: PINNED, frameworks: ['cra'] });
    expect(annex.frameworks.map((section) => section.framework)).toEqual(['cra']);
    expect(() =>
      buildConformanceAnnex(document, { generatedAt: PINNED, frameworks: ['soc2' as never] }),
    ).toThrow(/unknown framework: soc2/);
  });

  it('is deterministic for the same inputs and timestamp', async () => {
    const document = await cleanDocument();
    const options = {
      generatedAt: PINNED,
      sbom: sbomInput(),
      container: { reference: 'arniko:ci', digest: DIGEST, source: 'flag' as const, reason: null },
    };
    const first = buildConformanceAnnex(document, options);
    const second = buildConformanceAnnex(document, options);
    expect(canonicalJson(first)).toBe(canonicalJson(second));
  });

  it('carries the disclaimer and the status meanings in both formats', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), { generatedAt: PINNED });
    expect(annex.disclaimer).toBe(ANNEX_DISCLAIMER);
    expect(annex.disclaimer).toContain('not a certification');
    for (const status of CLAUSE_STATUSES) {
      expect(annex.statusMeaning[status]).toBe(CLAUSE_STATUS_MEANING[status]);
    }
    const markdown = renderAnnexMarkdown(annex);
    expect(markdown).toContain('not a certification');
    expect(markdown).toContain('## Status vocabulary');
    for (const status of CLAUSE_STATUSES) expect(markdown).toContain(`\`${status}\``);
    for (const section of annex.frameworks) {
      expect(markdown).toContain(section.label);
      for (const entry of section.clauses) expect(markdown).toContain(entry.clause.id);
    }
  });

  it('renders the evidence pointers, the SBOM and the digest in Markdown', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), {
      generatedAt: PINNED,
      sbom: sbomInput(),
      container: { reference: 'arniko:ci', digest: DIGEST, source: 'flag', reason: null },
    });
    const markdown = renderAnnexMarkdown(annex);
    expect(markdown).toContain('python.lang.security.audit.sqli');
    expect(markdown).toContain('src/db.ts:12');
    expect(markdown).toContain('left-pad');
    expect(markdown).toContain('pkg:npm/left-pad@1.3.0');
    expect(markdown).toContain(DIGEST);
    expect(markdown).toContain('arniko:ci');
    expect(markdown).toContain('## Coverage: which scanners ran');
    expect(markdown).toContain('## Findings: reachability split');
    expect(markdown).toContain('## Supply-chain artefacts');
    expect(markdown).toContain('## What this document does not say');
    expect(markdown).toContain('Scanner \'trivy\' did not run');
    expect(markdown).toContain('Scanner \'bandit\' failed');
  });

  it('writes a scanner reason as a sentence and keeps the unmapped count grammatical', async () => {
    const document = await normaliseScan(
      baseInput({
        scanners: [
          { tool: 'opengrep', status: 'completed', durationMs: 100, findings: 0 },
          {
            tool: 'arniko-iac',
            status: 'skipped',
            durationMs: 0,
            findings: 0,
            reason: 'the infrastructure files under the target hold no resource a check can be run against',
          },
        ],
        findings: [
          {
            tool: 'agentic-security',
            severity: 'info',
            title: 'Insufficient Agent Telemetry Data',
            description: 'No telemetry was recorded.',
            message: 'Insufficient Agent Telemetry Data',
            file: 'src/agent.ts',
            line: 1,
          },
        ],
      }),
      new JudgementProtocol(),
    );
    const annex = buildConformanceAnnex(document, { generatedAt: PINNED });
    const skipped = annex.limits.find((limit) => limit.includes("Scanner 'arniko-iac' did not run"));
    expect(skipped).toContain(
      'The infrastructure files under the target hold no resource a check can be run against. Its classes are unrepresented in this annex.',
    );
    expect(annex.limits).toContain(
      '1 finding has no entry in the mapping table and is listed as unmapped; it is not counted under any clause.',
    );
  });

  it('shows finding locations relative to an absolute scan target', async () => {
    const document = await normaliseScan(
      baseInput({
        target: '/repo/src',
        findings: [{ ...(FINDINGS[0] as ContractFindingInput), file: '/repo/src/db.ts', line: 12 }],
      }),
      new JudgementProtocol(),
    );
    const annex = buildConformanceAnnex(document, { generatedAt: PINNED });
    const mapped = annex.frameworks.flatMap((section) => section.clauses).flatMap((entry) => entry.findings);
    expect(mapped.length).toBeGreaterThan(0);
    for (const finding of mapped) expect(finding.location).toBe('db.ts:12');
    const markdown = renderAnnexMarkdown(annex);
    expect(markdown).toContain('`db.ts:12`');
    expect(markdown).not.toContain('/repo/src/db.ts');
  });

  it('puts the SBOM component table in an appendix after the clause tables', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), { generatedAt: PINNED, sbom: sbomInput() });
    const markdown = renderAnnexMarkdown(annex);
    const appendix = markdown.indexOf('## Appendix: SBOM components');
    const firstClauseTable = markdown.indexOf('## IEC 62443-4-2');
    expect(appendix).toBeGreaterThan(firstClauseTable);
    expect(markdown.indexOf('pkg:npm/left-pad@1.3.0')).toBeGreaterThan(appendix);
    expect(markdown).toContain('listed in the appendix at the end of this document');
  });

  it('never calls a product clean, compliant, certified or passed in the rendered document', async () => {
    const annex = buildConformanceAnnex(await cleanDocument(), {
      generatedAt: PINNED,
      sbom: sbomInput(),
      container: { reference: 'arniko:ci', digest: DIGEST, source: 'flag', reason: null },
    });
    const markdown = renderAnnexMarkdown(annex);
    expect(markdown).not.toMatch(/\bclean\b/i);
    expect(markdown).not.toMatch(/\bcompliant\b/i);
    expect(markdown).not.toMatch(/\bcertified\b/i);
    expect(markdown).not.toMatch(/\bpassed\b/i);
    // The disclaimer is the only place the word certification appears, and it says it is not one.
    expect(markdown).toContain('not a certification');
  });

  it('prints a terminal summary with coverage, findings, artefacts and one line per framework', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), { generatedAt: PINNED });
    const summary = renderAnnexSummary(annex);
    expect(summary).toContain('2/4 scanners completed, 1 failed, 1 skipped (coverage incomplete)');
    expect(summary).toContain('3 findings');
    expect(summary).toContain('SBOM not_evidenced; container digest not_applicable');
    expect(summary).toContain('iec62443:');
    expect(summary).toContain('machinery:');
    expect(summary).toContain('cra:');
  });

  it('keeps the fixture scanner rows intact in the coverage block', async () => {
    const annex = buildConformanceAnnex(await fixtureDocument(), { generatedAt: PINNED });
    expect(annex.coverage.scanners.map((scanner) => scanner.id)).toEqual(
      SCANNERS.map((scanner) => scanner.tool).sort(),
    );
  });
});
