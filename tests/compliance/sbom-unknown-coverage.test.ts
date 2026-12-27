/**
 * G5 — SBOM/VEX correctness: no guessed versions or licences, explicit coverage.
 *
 * Four claims, each asserted against the code that produces the document:
 *
 * 1. A lockfile entry with no version is reported as unresolved, never dropped
 *    and never given a made-up version.
 * 2. A package whose licence the tree does not state carries no licence, and
 *    the document says the licence is unknown rather than inventing one.
 * 3. A scan where a requested scanner did not run is incomplete, and the annex
 *    refuses to mark the clauses that depend on it.
 * 4. A planted source-to-sink route is `reachable` (and VEX says `affected`),
 *    while an unanalysed file stays `unknown` (`under_investigation`), never
 *    `unreachable` or `not_affected`.
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Spec, Validation } from '@cyclonedx/cyclonedx-library';
import { afterEach, describe, expect, it } from 'vitest';
import { buildConformanceAnnex } from '../../src/compliance/annex/index.js';
import { buildInventory, ingestSbom, renderCycloneDx, renderSpdx } from '../../src/compliance/sbom/index.js';
import { normaliseScan, type ContractFindingInput } from '../../src/contract/normalise.js';
import { buildIndex } from '../../src/graph/indexer.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { vexFromContract } from '../../src/vex/emit.js';
import { generateVexAttestation, probeVexEngine, verifyVexAttestation } from '../../src/vex/index.js';
import { baseInput, providerReturning } from '../contract/fixtures.js';

const PINNED = new Date('2026-01-02T03:04:05.000Z');
const validator = new Validation.JsonValidator(Spec.Version.v1dot6);

const HAS_SQLITE = sqliteAvailable();
const NODE_HAS_SQLITE = (() => {
  const [major = 0, minor = 0] = process.versions.node.split('.').map((part) => Number(part));
  return major > 22 || (major === 22 && minor >= 13);
})();

if (NODE_HAS_SQLITE && !HAS_SQLITE) {
  throw new Error('node:sqlite is missing on a Node version that should have it');
}

let work: string | null = null;

function tempTree(files: Record<string, string>): string {
  work = mkdtempSync(join(tmpdir(), 'arniko-g5-'));
  for (const [relative, content] of Object.entries(files)) {
    const absolute = join(work, relative);
    mkdirSync(join(absolute, '..'), { recursive: true });
    writeFileSync(absolute, content);
  }
  return work;
}

afterEach(() => {
  if (work) rmSync(work, { recursive: true, force: true });
  work = null;
});

describe('a lockfile entry with no version is unknown, not dropped or guessed', () => {
  it('reports the entry as unresolved and keeps it out of the components', async () => {
    const root = tempTree({
      'package.json': JSON.stringify({ name: 'fixture', version: '1.0.0', dependencies: { express: '^4.19.2' } }),
      'package-lock.json': JSON.stringify({
        name: 'fixture',
        lockfileVersion: 3,
        packages: {
          '': { name: 'fixture', version: '1.0.0' },
          'node_modules/express': { version: '4.19.2', license: 'MIT' },
          'node_modules/no-version': { license: 'MIT' },
        },
      }),
    });

    const inventory = await buildInventory({ root, timestamp: PINNED });
    expect(inventory.packages.map((pkg) => pkg.purl)).toEqual(['pkg:npm/express@4.19.2']);
    expect(inventory.packages.some((pkg) => pkg.version === '0.0.0')).toBe(false);
    expect(inventory.unresolved).toEqual([
      expect.objectContaining({
        name: 'no-version',
        ecosystem: 'npm',
        source: 'package-lock.json',
        reason: 'no_version',
      }),
    ]);
    expect(inventory.coverage).toMatchObject({
      sourcesRead: 1,
      sourcesUnreadable: 0,
      packages: 1,
      unresolved: 1,
      complete: false,
    });
    expect(inventory.coverage.gaps.join(' ')).toContain('unresolved');

    const document = renderCycloneDx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
    expect(await validator.validate(JSON.stringify(document))).toBeNull();
    const properties = new Map((document.metadata.properties ?? []).map((entry) => [entry.name, entry.value]));
    expect(properties.get('arniko:coverage:complete')).toBe('false');
    expect(properties.get('arniko:coverage:unresolved')).toBe('1');
    expect(
      (document.metadata.properties ?? []).some(
        (entry) => entry.name === 'arniko:coverage:gap' && entry.value.includes('unresolved'),
      ),
    ).toBe(true);
    expect(
      (document.metadata.properties ?? []).some(
        (entry) => entry.name === 'arniko:unresolved:npm' && entry.value.includes('no-version'),
      ),
    ).toBe(true);

    const spdx = renderSpdx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
    expect(spdx.creationInfo.comment).toContain('coverage: incomplete');
    expect(spdx.creationInfo.comment).toContain('1 unresolved');
    expect(spdx.annotations?.some((entry) => entry.comment.includes('unresolved npm package no-version'))).toBe(true);
  });

  it('keeps a Cargo.lock package with no version as an unresolved entry', async () => {
    const root = tempTree({
      'Cargo.toml': '[package]\nname = "fixture"\nversion = "0.1.0"\n',
      'Cargo.lock': '[[package]]\nname = "serde"\nversion = "1.0.203"\n\n[[package]]\nname = "unversioned"\n',
    });
    const inventory = await buildInventory({ root, timestamp: PINNED });
    expect(inventory.packages.map((pkg) => pkg.purl)).toEqual(['pkg:cargo/serde@1.0.203']);
    expect(inventory.unresolved).toEqual([
      expect.objectContaining({ name: 'unversioned', ecosystem: 'cargo', reason: 'no_version' }),
    ]);
    expect(inventory.coverage.complete).toBe(false);
  });
});

describe('a missing licence is unknown, not a guessed default', () => {
  it('emits no licence, counts the gap, and says so in both formats', async () => {
    const root = tempTree({
      'package.json': JSON.stringify({ name: 'fixture', version: '1.0.0' }),
      'package-lock.json': JSON.stringify({
        name: 'fixture',
        lockfileVersion: 3,
        packages: {
          '': { name: 'fixture', version: '1.0.0' },
          'node_modules/with-licence': { version: '1.0.0', license: 'MIT' },
          'node_modules/no-licence': { version: '2.0.0' },
        },
      }),
    });

    const inventory = await buildInventory({ root, timestamp: PINNED });
    const noLicence = inventory.packages.find((pkg) => pkg.name === 'no-licence');
    expect(noLicence?.licences).toEqual([]);
    expect(inventory.packages.find((pkg) => pkg.name === 'with-licence')?.licences).toEqual(['MIT']);
    expect(inventory.coverage.licencesUnknown).toBe(1);
    expect(inventory.coverage.gaps.join(' ')).toContain('1 of 2 packages state no licence');

    const document = renderCycloneDx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
    expect(await validator.validate(JSON.stringify(document))).toBeNull();
    const emitted = document.components.find((component) => component.name === 'no-licence');
    expect(emitted?.licenses).toBeUndefined();
    expect(emitted?.licenses ?? []).not.toContainEqual({ license: { name: 'MIT' } });
    const properties = new Map((document.metadata.properties ?? []).map((entry) => [entry.name, entry.value]));
    expect(properties.get('arniko:coverage:packages')).toBe('2 packages, 1 with unknown licence');
    expect(
      (document.metadata.properties ?? []).some(
        (entry) => entry.name === 'arniko:coverage:gap' && entry.value.includes('licence is unknown'),
      ),
    ).toBe(true);

    const spdx = renderSpdx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
    const spdxPackage = spdx.packages.find((entry) => entry.name === 'no-licence');
    expect(spdxPackage?.licenseDeclared).toBe('NOASSERTION');
    expect(spdx.creationInfo.comment).toContain('1 with unknown licence');
    const ingested = ingestSbom(JSON.stringify(document));
    expect(ingested.packages.find((pkg) => pkg.name === 'no-licence')?.licences).toEqual([]);
  });

  it.skipIf(!probeVexEngine().available)('records unknown in the signed VEX attestation instead of NOASSERTION', () => {
    const document = generateVexAttestation({
      projectName: 'fixture',
      projectVersion: '0.1.0',
      signingSeed: 'test-seed-not-a-production-key',
      projectPurl: 'pkg:generic/fixture@0.1.0',
      components: [
        { name: 'no-facts' },
        { name: 'noassert', version: '1.0.0', purl: 'pkg:npm/noassert@1.0.0', spdxLicense: 'NOASSERTION' },
        { name: 'stated', version: '1.2.3', purl: 'pkg:npm/stated@1.2.3', spdxLicense: 'MIT' },
      ],
      findings: [{ vulnerabilityId: 'CVE-2026-1', cweId: 'CWE-78', productPurl: 'pkg:generic/no-facts' }],
    });

    expect(document.components.find((component) => component.name === 'no-facts')).toEqual({
      name: 'no-facts',
      version: 'unknown',
      purl: 'pkg:generic/no-facts',
      spdx_license: 'unknown',
    });
    expect(document.components.find((component) => component.name === 'noassert')?.spdx_license).toBe('unknown');
    expect(document.components.find((component) => component.name === 'stated')?.spdx_license).toBe('MIT');
    expect(document.coverage).toMatchObject({
      components_total: 3,
      components_with_unknown_version: 1,
      components_with_unknown_licence: 2,
      unknown_version_components: ['no-facts'],
      unknown_licence_components: ['no-facts', 'noassert'],
      complete: false,
    });
    expect(verifyVexAttestation(document).valid).toBe(true);

    const tampered = {
      ...document,
      coverage: { ...(document.coverage as NonNullable<typeof document.coverage>), complete: true },
    };
    expect(verifyVexAttestation(tampered).valid).toBe(false);

    const { coverage: _coverage, ...legacy } = document;
    expect(verifyVexAttestation(legacy as typeof document).valid).toBe(true);
  });
});

describe('a scanner that did not run leaves the scan incomplete', () => {
  it('reports the skipped scanner, an unverified capability and an incomplete annex', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [],
        scanners: [
          {
            tool: 'opengrep',
            status: 'skipped',
            durationMs: 0,
            findings: 0,
            reason: 'opengrep CLI not found (checked `opengrep --version`)',
          },
        ],
      }),
      new JudgementProtocol(),
    );

    expect(document.coverage.complete).toBe(false);
    expect(document.coverage.requested).toBe(1);
    expect(document.coverage.completed).toBe(0);
    expect(document.coverage.skipped).toBe(1);
    expect(document.coverage.skippedScanners).toEqual(['opengrep']);
    expect(document.coverage.capabilities?.find((entry) => entry.id === 'sast')?.status).toBe('binary_missing');
    expect(document.coverage.unverified).toContain('sast');

    const annex = buildConformanceAnnex(document, { generatedAt: '2026-12-26T00:00:00.000Z' });
    expect(annex.coverage.complete).toBe(false);
    const sbomClause = annex.frameworks
      .find((section) => section.framework === 'cra')
      ?.clauses.find((entry) => entry.clause.id === 'CRA Annex I Part II(1)');
    expect(sbomClause?.status).toBe('not_evidenced');
  });
});

describe('a planted source-to-sink route is reachable, and an unanalysed file stays unknown', () => {
  const ROUTES = `import express from 'express';
import { runCommand } from './service';

const app = express();

app.post('/convert', (req, res) => {
  const target = req.query.target as string;
  runCommand(target);
  res.send('ok');
});
`;
  const SERVICE = `import { child_process } from 'node:child_process';

export function runCommand(cmd: string): void {
  child_process.exec(\`convert \${cmd}\`, () => undefined);
}
`;

  it.skipIf(!HAS_SQLITE)('traces the planted route and maps it to reachable / affected', async () => {
    const root = tempTree({
      'package.json': JSON.stringify({ name: 'g5-fixture', dependencies: { express: '^4' } }),
      'app/routes.ts': ROUTES,
      'app/service.ts': SERVICE,
    });
    const dbPath = join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    let graph;
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    const tracer = new Tracer(graph);
    const sinkLine = SERVICE.split('\n').findIndex((line) => line.includes('child_process.exec')) + 1;

    const reachableTrace = tracer.trace({ file: 'app/service.ts', line: sinkLine, cwe: 'CWE-78' });
    const reachable = reachabilityFromTrace(reachableTrace, 'graph_g5');
    expect(reachable).toMatchObject({ status: 'analysed', reachable: true, sinkConfirmed: true });
    if (reachable.status === 'analysed') {
      expect(reachable.path.map((hop) => hop.qualifiedName)).toContain('runCommand');
      expect(reachable.path.at(-1)?.line).toBe(sinkLine);
    }

    const unknownTrace = tracer.trace({ file: 'app/unindexed.ts', line: 4, cwe: 'CWE-78' });
    const unknown = reachabilityFromTrace(unknownTrace, 'graph_g5');
    expect(unknown.status).toBe('inconclusive');

    const finding: ContractFindingInput = {
      tool: 'opengrep',
      severity: 'high',
      title: 'Command injection',
      description: 'A request value reaches exec',
      message: 'Command injection: A request value reaches exec',
      file: 'app/service.ts',
      line: sinkLine,
      ruleId: 'CWE-78',
      cwe: 'CWE-78',
    };
    const product = { purl: 'pkg:npm/g5-fixture@1.0.0' };

    const reachableDocument = await normaliseScan(
      baseInput({ findings: [finding], scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }] }),
      new JudgementProtocol({ reachability: providerReturning(reachable) }),
    );
    expect(reachableDocument.findings[0]?.state).toBe('reachable');
    const reachableVex = vexFromContract(reachableDocument, { product, now: PINNED });
    expect(reachableVex.statements[0]?.status).toBe('affected');

    const unknownDocument = await normaliseScan(
      baseInput({ findings: [finding], scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }] }),
      new JudgementProtocol({ reachability: providerReturning(unknown) }),
    );
    expect(unknownDocument.findings[0]?.state).toBe('unknown');
    const unknownVex = vexFromContract(unknownDocument, { product, now: PINNED });
    expect(unknownVex.statements[0]?.status).toBe('under_investigation');
    expect(unknownVex.statements[0]?.status).not.toBe('not_affected');
  });
});
