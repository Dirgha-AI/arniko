/**
 * `arniko annex` as a user runs it: a contract document, an SBOM and a digest
 * on disk, the CLI spawned as a child process, and the two documents it writes.
 *
 * The command exists to answer an auditor, so the tests check the ways it could
 * answer dishonestly: treating an input it could not read as a run with no
 * findings, marking a clause met on incomplete coverage, and writing a
 * document without the disclaimer.
 */

import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { CYCLONEDX_SPEC_VERSION, ingestSbom, renderCycloneDx } from '../../src/compliance/sbom/index.js';
import type { SbomInventory } from '../../src/compliance/sbom/types.js';
import { canonicalJsonPretty } from '../../src/contract/canonical.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { baseInput } from '../contract/fixtures.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const DIGEST = `sha256:${'b'.repeat(64)}`;

interface CliRun {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runAnnex(args: string[]): CliRun {
  const result = spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', 'annex', ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_LOG_LEVEL: 'error' },
  });
  if (result.error) throw result.error;
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

let work = '';
let completeScan = '';
let incompleteScan = '';
let failedScan = '';
let imageScan = '';
let sbomPath = '';
let emptyTarget = '';

beforeAll(async () => {
  work = await mkdtemp(join(tmpdir(), 'arniko-annex-'));
  emptyTarget = await mkdtemp(join(tmpdir(), 'arniko-annex-empty-'));

  const complete = await normaliseScan(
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
  completeScan = join(work, 'scan-complete.json');
  await writeFile(completeScan, `${canonicalJsonPretty(complete)}\n`);

  const incomplete = await normaliseScan(baseInput(), new JudgementProtocol());
  incompleteScan = join(work, 'scan-incomplete.json');
  await writeFile(incompleteScan, `${canonicalJsonPretty(incomplete)}\n`);

  const failed = await normaliseScan(
    baseInput({ status: 'failed', error: 'the orchestrator stopped' }),
    new JudgementProtocol(),
  );
  failedScan = join(work, 'scan-failed.json');
  await writeFile(failedScan, `${canonicalJsonPretty(failed)}\n`);

  const image = await normaliseScan(
    baseInput({
      findings: [],
      target: 'alpine:3.19',
      targetKind: 'image',
      targetDigest: DIGEST,
      scanners: [{ tool: 'trivy', status: 'completed', durationMs: 100, findings: 0 }],
    }),
    new JudgementProtocol(),
  );
  imageScan = join(work, 'scan-image.json');
  await writeFile(imageScan, `${canonicalJsonPretty(image)}\n`);

  const inventory: SbomInventory = {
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
    coverage: {
      sourcesRead: 1,
      sourcesUnreadable: 0,
      packages: 1,
      unresolved: 0,
      licencesUnknown: 0,
      complete: true,
      gaps: [],
    },
  };
  const document = renderCycloneDx(inventory, { timestamp: new Date('2026-12-25T00:00:00.000Z') });
  ingestSbom(document);
  sbomPath = join(work, 'bom.cdx.json');
  await writeFile(sbomPath, `${JSON.stringify(document, null, 2)}\n`);
});

describe('arniko annex', () => {
  it('writes the Markdown and JSON annex for a completed scan with an SBOM and a digest', async () => {
    const markdownPath = join(work, 'annex.md');
    const jsonPath = join(work, 'annex.json');
    const run = runAnnex([
      '--findings',
      completeScan,
      '--sbom',
      sbomPath,
      '--image-ref',
      'arniko:ci',
      '--image-digest',
      DIGEST,
      '--output',
      markdownPath,
      '--json',
      jsonPath,
    ]);
    expect(run.status).toBe(0);
    expect(run.stderr).toContain('4/4 scanners completed');
    expect(run.stderr).toContain('written to');

    const markdown = await readFile(markdownPath, 'utf8');
    expect(markdown).toContain('# Conformance annex:');
    expect(markdown).toContain('not a certification');
    expect(markdown).toContain('62443-4-2 CR 3.5');
    expect(markdown).toContain('MR Annex III 1.1.9(3)');
    expect(markdown).toContain('CRA Art. 14(2)(a)');
    expect(markdown).toContain('left-pad');
    expect(markdown).toContain(DIGEST);
    expect(markdown).toContain('Coverage is complete');

    const annex = JSON.parse(await readFile(jsonPath, 'utf8')) as {
      schema: string;
      disclaimer: string;
      coverage: { complete: boolean; completed: number; requested: number };
      findings: { total: number };
      sbom: { present: boolean; componentCount: number };
      container: { digest: string | null; reference: string | null; source: string | null };
      artefacts: { sbom: { status: string }; container: { status: string } };
      frameworks: Array<{ framework: string; summary: Record<string, number> }>;
    };
    expect(annex.schema).toBe('arniko.conformance-annex/1');
    expect(annex.disclaimer).toContain('not a certification');
    expect(annex.coverage).toMatchObject({ complete: true, completed: 4, requested: 4 });
    expect(annex.findings.total).toBe(0);
    expect(annex.sbom).toMatchObject({ present: true, componentCount: 1 });
    expect(annex.container).toMatchObject({ digest: DIGEST, reference: 'arniko:ci', source: 'flag' });
    expect(annex.artefacts.sbom.status).toBe('met');
    expect(annex.artefacts.container.status).toBe('met');
    expect(annex.frameworks.map((section) => section.framework)).toEqual(['iec62443', 'machinery', 'cra']);
  });

  it('exits 1 for a scan with incomplete coverage and still writes the annex naming the gaps', async () => {
    const markdownPath = join(work, 'annex-incomplete.md');
    const run = runAnnex(['--findings', incompleteScan, '--sbom', sbomPath, '-o', markdownPath]);
    expect(run.status).toBe(1);
    expect(run.stderr).toContain('2/4 scanners completed, 1 failed, 1 skipped (coverage incomplete)');
    const markdown = await readFile(markdownPath, 'utf8');
    expect(markdown).toContain('Coverage is incomplete');
    expect(markdown).toContain("Scanner 'trivy' did not run");
    expect(markdown).toContain("Scanner 'bandit' failed");
    expect(markdown).toContain('**not_met**');
    expect(markdown).toContain('**not_evidenced**');
  });

  it('exits 1 for a failed scan and still writes the annex saying so', async () => {
    const markdownPath = join(work, 'annex-failed.md');
    const run = runAnnex(['--findings', failedScan, '--sbom', sbomPath, '-o', markdownPath]);
    expect(run.status).toBe(1);
    const markdown = await readFile(markdownPath, 'utf8');
    expect(markdown).toContain("ended as 'failed'");
    expect(markdown).toContain('the orchestrator stopped');
  });

  it('reads the container digest from an image scan target when no flag is given', async () => {
    const run = runAnnex(['--findings', imageScan, '--sbom', sbomPath, '--format', 'json']);
    expect(run.status).toBe(0);
    const annex = JSON.parse(run.stdout) as {
      container: { digest: string | null; reference: string | null; source: string | null };
      artefacts: { container: { status: string } };
    };
    expect(annex.container).toMatchObject({ digest: DIGEST, reference: 'alpine:3.19', source: 'scan-target' });
    expect(annex.artefacts.container.status).toBe('met');
  });

  it('generates an SBOM from --target when --sbom is not given', async () => {
    const run = runAnnex([
      '--findings',
      completeScan,
      '--target',
      join(repoRoot, 'tests', 'fixtures', 'sbom', 'npm-package-lock'),
      '--format',
      'json',
    ]);
    expect(run.status).toBe(0);
    const annex = JSON.parse(run.stdout) as {
      sbom: { present: boolean; format: string | null; specVersion: string | null; componentCount: number };
      artefacts: { sbom: { status: string } };
    };
    expect(annex.sbom.present).toBe(true);
    expect(annex.sbom.format).toBe('cyclonedx');
    expect(annex.sbom.specVersion).toBe(CYCLONEDX_SPEC_VERSION);
    expect(annex.sbom.componentCount).toBeGreaterThan(0);
    expect(annex.artefacts.sbom.status).toBe('met');
  });

  it('marks the SBOM not_applicable when --sbom is omitted and the target has no manifest', async () => {
    const run = runAnnex(['--findings', completeScan, '--target', emptyTarget, '--format', 'json']);
    expect(run.status).toBe(0);
    const annex = JSON.parse(run.stdout) as {
      sbom: { present: boolean; reason: string | null };
      artefacts: { sbom: { status: string; reason: string } };
      frameworks: Array<{ framework: string; clauses: Array<{ clause: { id: string }; status: string }> }>;
    };
    expect(annex.sbom.present).toBe(false);
    expect(annex.artefacts.sbom.status).toBe('not_applicable');
    const cra = annex.frameworks.find((section) => section.framework === 'cra');
    expect(cra?.clauses.find((entry) => entry.clause.id === 'CRA Annex I Part II(1)')?.status).toBe(
      'not_applicable',
    );
  });

  it('keeps the image reference and marks the container not_evidenced when an image scan has no digest', async () => {
    const noDigest = await normaliseScan(
      baseInput({
        findings: [],
        target: 'alpine:3.19',
        targetKind: 'image',
        scanners: [{ tool: 'trivy', status: 'completed', durationMs: 100, findings: 0 }],
      }),
      new JudgementProtocol(),
    );
    const path = join(work, 'scan-image-no-digest.json');
    await writeFile(path, `${canonicalJsonPretty(noDigest)}
`);
    const run = runAnnex(['--findings', path, '--sbom', sbomPath, '--format', 'json']);
    expect(run.status).toBe(0);
    const annex = JSON.parse(run.stdout) as {
      container: { reference: string | null; digest: string | null };
      artefacts: { container: { status: string; reason: string } };
    };
    expect(annex.container.reference).toBe('alpine:3.19');
    expect(annex.container.digest).toBeNull();
    expect(annex.artefacts.container.status).toBe('not_evidenced');
    expect(annex.artefacts.container.reason).toContain('no resolved digest');
  });

  it('records the SBOM source as the target the caller gave, not the resolved absolute path', () => {
    const run = runAnnex([
      '--findings',
      completeScan,
      '--target',
      'tests/fixtures/sbom/npm-package-lock',
      '--format',
      'json',
    ]);
    expect(run.status).toBe(0);
    const annex = JSON.parse(run.stdout) as { sbom: { source: string | null } };
    expect(annex.sbom.source).toBe('tests/fixtures/sbom/npm-package-lock');
  });

  it('writes JSON to stdout with --format json and Markdown by default', async () => {
    const json = runAnnex(['--findings', completeScan, '--sbom', sbomPath, '--format', 'json']);
    expect(json.status).toBe(0);
    expect((JSON.parse(json.stdout) as { schema: string }).schema).toBe('arniko.conformance-annex/1');

    const markdown = runAnnex(['--findings', completeScan, '--sbom', sbomPath]);
    expect(markdown.status).toBe(0);
    expect(markdown.stdout).toContain('# Conformance annex:');
  });

  it('reports only the frameworks named on the command line', () => {
    const run = runAnnex(['--findings', completeScan, '--sbom', sbomPath, '--frameworks', 'cra', '--format', 'json']);
    expect(run.status).toBe(0);
    const annex = JSON.parse(run.stdout) as { frameworks: Array<{ framework: string }> };
    expect(annex.frameworks.map((section) => section.framework)).toEqual(['cra']);
  });

  it('asks for a scan document when none is given', () => {
    const run = runAnnex([]);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('--findings <file> is required');
  });

  it('refuses a digest that is not a sha256 or sha512 digest', () => {
    const run = runAnnex(['--findings', completeScan, '--sbom', sbomPath, '--image-digest', 'latest']);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('--image-digest must be');
    expect(run.stdout).toBe('');
  });

  it('refuses a framework name it does not know instead of dropping it', () => {
    const run = runAnnex(['--findings', completeScan, '--sbom', sbomPath, '--frameworks', 'iec62443,soc2']);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('unknown framework soc2');
  });

  it('refuses a format it does not write instead of printing Markdown under another name', () => {
    for (const format of ['sarif', 'table', 'junit']) {
      const run = runAnnex(['--findings', completeScan, '--sbom', sbomPath, '--format', format]);
      expect(run.status, format).toBe(2);
      expect(run.stderr).toContain('is not an annex format');
      expect(run.stdout).toBe('');
    }
  });

  it('refuses a file that is not a contract document instead of reading it as no findings', async () => {
    const notADocument = join(work, 'not-a-scan.json');
    await writeFile(notADocument, JSON.stringify({ findings: [] }));
    const run = runAnnex(['--findings', notADocument, '--sbom', sbomPath]);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('is not an arniko.findings/2 document');
    expect(run.stdout).toBe('');
  });

  it('refuses an SBOM it cannot read instead of writing an annex with no SBOM', async () => {
    const broken = join(work, 'broken-sbom.json');
    await writeFile(broken, '{"hello":"world"}');
    const run = runAnnex(['--findings', completeScan, '--sbom', broken]);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('could not be read as an SBOM');
    expect(run.stdout).toBe('');
  });
});
