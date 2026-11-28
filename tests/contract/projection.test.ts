/**
 * The projections add nothing but declared aliases.
 *
 * The MCP result and any other agent-facing projection are the contract plus the
 * field names consumers already parse. This file holds that to a property:
 * removing exactly the alias set gives back the document byte for byte, so an
 * alias can never disagree with the field it duplicates and no unverified field
 * can appear beside the contract.
 */

import { describe, expect, it } from 'vitest';
import { canonicalJson } from '../../src/contract/canonical.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { contractPart, projectForAgents } from '../../src/contract/project.js';
import { contractIssues } from '../../src/contract/validate.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { baseInput } from './fixtures.js';

const TOP_LEVEL_ALIASES = [
  'schemaVersion',
  'scanId',
  'status',
  'target',
  'startedAt',
  'completedAt',
  'durationMs',
  'error',
  'tools',
];

const FINDING_ALIASES = ['tool', 'ruleId', 'rule_id', 'description', 'file', 'line'];

describe('the agent projection', () => {
  it('is the contract plus exactly the declared aliases', async () => {
    const document = await normaliseScan(baseInput(), new JudgementProtocol());
    const projection = projectForAgents(document);

    const addedTopLevel = Object.keys(projection).filter((key) => !(key in document)).sort();
    expect(addedTopLevel).toEqual([...TOP_LEVEL_ALIASES].sort());

    const addedOnFinding = Object.keys(projection.findings[0] ?? {}).filter(
      (key) => !(key in (document.findings[0] ?? {})),
    );
    expect(addedOnFinding.sort()).toEqual([...FINDING_ALIASES].sort());

    const addedOnScanner = Object.keys(projection.tools[0] ?? {}).filter(
      (key) => !(key in (document.scanners[0] ?? {})),
    );
    expect(addedOnScanner).toEqual(['tool']);
  });

  it('gives the document back when the aliases are removed', async () => {
    const document = await normaliseScan(baseInput(), new JudgementProtocol());
    const projection = projectForAgents(document);

    expect(canonicalJson(contractPart(projection))).toBe(canonicalJson(document));
    expect(contractIssues(contractPart(projection))).toEqual([]);
  });

  it('copies every alias from its contract field', async () => {
    const document = await normaliseScan(baseInput(), new JudgementProtocol());
    const projection = projectForAgents(document);

    expect(projection.schemaVersion).toBe(document.schema);
    expect(projection.scanId).toBe(document.scan.id);
    expect(projection.tools.map((scanner) => scanner.id)).toEqual(document.scanners.map((scanner) => scanner.id));
    for (const [index, scanner] of projection.tools.entries()) {
      expect(scanner.tool).toBe(document.scanners[index]?.id);
    }
    expect(projection.target).toBe(document.scan.target);

    for (const [index, finding] of projection.findings.entries()) {
      const source = document.findings[index];
      expect(finding.tool).toBe(source?.scanner);
      expect(finding.ruleId).toBe(source?.rule);
      expect(finding.rule_id).toBe(source?.rule);
      expect(finding.description).toBe(source?.message);
      expect(finding.file).toBe(source?.location?.file ?? null);
      expect(finding.line).toBe(source?.location?.line ?? null);
    }
  });

  it('carries the weighted severity as a contract field', async () => {
    const document = await normaliseScan(
      baseInput({ risk: { score: 42, level: 'high', counts: { critical: 0, high: 2, medium: 0, low: 1, info: 0 } } }),
      new JudgementProtocol(),
    );

    expect(document.risk?.score).toBe(42);
    expect(projectForAgents(document).risk).toBe(document.risk);
    expect(contractIssues(projectForAgents(document) && contractPart(projectForAgents(document)))).toEqual([]);
  });
});
