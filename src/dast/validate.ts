/**
 * Validating a declared pack, before any file is touched.
 *
 * Two passes, because the refusals that matter most are not schema faults. A
 * pack with no probes at all, a probe that omits its `oracle`, a probe whose
 * oracle sits outside the closed `OracleKind` list, and a pack that declares
 * no hardened twin are each refused under a named reason first. Only then
 * does the structural schema (`rules/dast/schema.json`, mirrored here) have
 * its say over ids, versions, CWE shape and request fields.
 *
 * The split is deliberate. A generic schema error for a missing `oracle`
 * would tell an author their YAML is malformed when the actual fault is
 * categorical: the pack asks for a judgement nobody is allowed to give. The
 * named reasons line up with the rest of the product — `pack-without-oracle`
 * is an `OracleReason` in `src/oracle/types.ts`, spelt the same way.
 *
 * This module never throws for a fault in the pack document. It collects
 * every issue it can find and returns them; `load.ts` turns a non-empty list
 * into a `DastPackError`.
 */

import { z } from 'zod';
import {
  DAST_FIXTURE_KINDS,
  ORACLE_KINDS,
  type DastFixtureKind,
  type DastPackIssue,
  type DastProbeDeclaration,
  type DeclaredDastPack,
} from './types.js';

/** The refusal, carrying every named reason rather than the first one met. */
export class DastPackError extends Error {
  readonly issues: readonly DastPackIssue[];

  constructor(issues: readonly DastPackIssue[]) {
    super(
      `DAST pack refused:\n${issues
        .map((issue) => `- [${issue.code}]${issue.path ? ` ${issue.path}:` : ''} ${issue.message}`)
        .join('\n')}`,
    );
    this.name = 'DastPackError';
    this.issues = issues;
  }
}

export type DastPackValidation =
  | { readonly ok: true; readonly pack: DeclaredDastPack }
  | { readonly ok: false; readonly issues: readonly DastPackIssue[] };

const RequestSchema = z.strictObject({
  method: z.string().min(1),
  path: z.string().min(1),
  headers: z.record(z.string(), z.string()).optional(),
  body: z.string().optional(),
});

const ProbeSchema = z.strictObject({
  id: z.string().min(1),
  // Presence and membership of the closed list are named pre-checks below.
  // The schema only proves a string is there, so its failures stay structural.
  oracle: z.string().min(1),
  request: RequestSchema,
  comparison: RequestSchema.optional(),
  timingThresholdMs: z.number().positive().optional(),
  expectedDifference: z.enum(['structural', 'content', 'contains']).optional(),
  expectedLiteral: z.string().min(1).optional(),
  expect: z.string().min(1).optional(),
});

const FixturesSchema = z.strictObject({
  vulnerable: z.string().min(1),
  hardened: z.string().min(1),
  absence: z.string().min(1),
});

const PackSchema = z.strictObject({
  id: z.string().min(3),
  version: z.string().regex(/^\d+\.\d+\.\d+$/, 'version must be major.minor.patch'),
  class: z.string().min(1),
  name: z.string().min(1).optional(),
  cwe: z.string().regex(/^CWE-\d+$/, 'cwe must look like CWE-601'),
  owasp: z.string().min(1).optional(),
  description: z.string().min(1).optional(),
  probes: z.array(ProbeSchema).min(1),
  fixtures: FixturesSchema,
});

type PackDocument = z.infer<typeof PackSchema>;

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

const FIXTURE_WHY: Record<DastFixtureKind, string> = {
  vulnerable:
    "declares no 'vulnerable' fixture. The vulnerable case is the defect present; it is the target the oracle must prove the class against.",
  hardened:
    "declares no 'hardened' fixture. The hardened twin is the same surface with the weakness removed; without it nothing proves the oracle stays silent on the fix rather than firing on everything.",
  absence:
    "declares no 'absence' fixture. The absence case holds code with no such surface at all; without it, silence on missing code is never tested and reads as a pass.",
};

/** Every probe must name an oracle from the closed list. The load-bearing check. */
function checkOracles(document: Record<string, unknown>, source: string, issues: DastPackIssue[]): void {
  const probes = document['probes'];
  if (!Array.isArray(probes) || probes.length === 0) {
    issues.push({
      code: 'pack-without-oracle',
      path: 'probes',
      message: `${source} declares no probes, so no oracle can decide any of them. A pack without an oracle is refused: there is deliberately no way to ship an attack the product cannot judge.`,
    });
    return;
  }

  const seen = new Set<string>();
  probes.forEach((probe, index) => {
    const path = `probes[${index}]`;
    const record = asRecord(probe);
    if (!record) {
      issues.push({ code: 'invalid-pack', path, message: `${source}: ${path} is not a mapping.` });
      return;
    }
    const id = typeof record['id'] === 'string' && record['id'] !== '' ? record['id'] : undefined;
    if (id) {
      if (seen.has(id)) {
        issues.push({
          code: 'duplicate-probe-id',
          path: `${path}.id`,
          message: `${source}: probe id '${id}' is declared twice. Probe ids are how a step log cites a probe, so they must be unique within the pack.`,
        });
      }
      seen.add(id);
    }
    const label = id ? `probe '${id}'` : path;
    const oracle = record['oracle'];
    if (typeof oracle !== 'string' || oracle.trim() === '') {
      issues.push({
        code: 'pack-without-oracle',
        path: `${path}.oracle`,
        message: `${source}: ${label} declares no oracle. Every probe names the OracleKind that decides it; without one the pack is refused (pack-without-oracle), because an undecidable attack can never become a finding.`,
      });
    } else if (!(ORACLE_KINDS as readonly string[]).includes(oracle)) {
      issues.push({
        code: 'unknown-oracle-kind',
        path: `${path}.oracle`,
        message: `${source}: ${label} declares oracle '${oracle}', which is outside the closed OracleKind list (${ORACLE_KINDS.join(', ')}). There is deliberately no 'model' member: an LLM is not an evidence source.`,
      });
    }
  });
}

/** All three fixture kinds must be declared. Which kinds are missing is named. */
function checkFixturesDeclared(document: Record<string, unknown>, source: string, issues: DastPackIssue[]): void {
  const fixtures = asRecord(document['fixtures']);
  for (const kind of DAST_FIXTURE_KINDS) {
    const declared = fixtures?.[kind];
    if (typeof declared !== 'string' || declared.trim() === '') {
      issues.push({
        code: 'missing-fixture',
        fixture: kind,
        path: `fixtures.${kind}`,
        message: `${source} ${FIXTURE_WHY[kind]}`,
      });
    }
  }
}

/** A timing oracle with no threshold cannot discriminate; it would guess. */
function checkTimingProbes(data: PackDocument, source: string, issues: DastPackIssue[]): void {
  data.probes.forEach((probe, index) => {
    if (probe.oracle === 'timing' && probe.timingThresholdMs === undefined) {
      issues.push({
        code: 'invalid-pack',
        path: `probes[${index}].timingThresholdMs`,
        message: `${source}: probe '${probe.id}' declares a timing oracle with no timingThresholdMs. Without a threshold there is no measured delay that counts as proof.`,
      });
    }
  });
}

function toDeclared(data: PackDocument): DeclaredDastPack {
  const probes: DastProbeDeclaration[] = data.probes.map((probe) => ({
    id: probe.id,
    // checkOracles has already refused every value outside ORACLE_KINDS; the
    // schema proves only that a string is present, so narrow it here, once.
    oracle: probe.oracle as DastProbeDeclaration['oracle'],
    request: probe.request,
    ...(probe.comparison !== undefined ? { comparison: probe.comparison } : {}),
    ...(probe.timingThresholdMs !== undefined ? { timingThresholdMs: probe.timingThresholdMs } : {}),
    ...(probe.expectedDifference !== undefined
      ? { expectedDifference: probe.expectedDifference }
      : {}),
    ...(probe.expectedLiteral !== undefined ? { expectedLiteral: probe.expectedLiteral } : {}),
    ...(probe.expect !== undefined ? { expect: probe.expect } : {}),
  }));
  return {
    id: data.id,
    version: data.version,
    class: data.class,
    ...(data.name !== undefined ? { name: data.name } : {}),
    cwe: data.cwe,
    ...(data.owasp !== undefined ? { owasp: data.owasp } : {}),
    ...(data.description !== undefined ? { description: data.description } : {}),
    probes,
    fixtures: data.fixtures,
  };
}

/**
 * Validate a parsed pack document. `source` names the pack in messages — a
 * file name from the loader, a pack id when one is known.
 */
export function validateDastPack(raw: unknown, source = 'pack'): DastPackValidation {
  const document = asRecord(raw);
  if (!document) {
    return {
      ok: false,
      issues: [{ code: 'invalid-pack', message: `${source} is not a mapping; a DAST pack is one YAML document.` }],
    };
  }

  const issues: DastPackIssue[] = [];
  checkOracles(document, source, issues);
  checkFixturesDeclared(document, source, issues);

  let data: PackDocument | null = null;
  const parsed = PackSchema.safeParse(raw);
  if (!parsed.success) {
    for (const issue of parsed.error.issues) {
      const path = issue.path.join('.');
      issues.push({
        code: 'invalid-pack',
        ...(path ? { path } : {}),
        message: `${source}: ${path || '(root)'} ${issue.message}`,
      });
    }
  } else {
    data = parsed.data;
    checkTimingProbes(data, source, issues);
  }

  if (issues.length > 0 || !data) return { ok: false, issues };
  return { ok: true, pack: toDeclared(data) };
}
