/**
 * DAST attack packs: declarative attack steps a target is tested with.
 *
 * A pack is data, in the same sense an IaC check pack is data: an id, a class,
 * a CWE, a list of probes, and the fixtures that hold each probe honest. What
 * differs is the contract a probe answers to. `src/oracle/types.ts` is frozen
 * and normative — an `AttackProbe` names the `OracleKind` that decides it, and
 * the list of kinds is closed, with deliberately no `model` member.
 *
 * The rule this module exists to enforce follows from that contract: a pack
 * whose probes declare no oracle, or an oracle outside the closed list, is
 * refused at load. A pack without an oracle could only ever produce a finding
 * nobody can judge, so it does not enter the product. The refusal carries a
 * named reason (see `DastPackIssueCode`) rather than a bare schema error,
 * because "your YAML is at line 14" is not an explanation a pack author can
 * act on.
 *
 * Fixtures are required, in three kinds, and the loader refuses a pack that
 * omits any of them:
 *
 * - `vulnerable`: the defect present. The oracle must prove the class here.
 * - `hardened`: the same surface with the weakness removed. The hardened
 *   twin is what stops an oracle that fires on everything looking correct.
 * - `absence`: code with no such surface at all. Silence here is what keeps
 *   "the endpoint is not there" from reading as "the endpoint is safe".
 */

import type { AttackProbe, OracleKind } from '../oracle/types.js';

/**
 * The closed list of oracle kinds a pack may declare.
 *
 * Mirrors `OracleKind` in `src/oracle/types.ts` member for member. The two
 * guards below make drift a compile error in both directions: `satisfies`
 * refuses a member that is not an `OracleKind`, and `ORACLE_KINDS_COMPLETE`
 * refuses a contract that gains a kind this list does not carry.
 */
export const ORACLE_KINDS = ['differential', 'timing', 'out-of-band', 'canary', 'state-diff'] as const satisfies readonly OracleKind[];

/** `true` while `ORACLE_KINDS` covers every member of the frozen `OracleKind`. */
export type OracleKindsComplete = Exclude<OracleKind, (typeof ORACLE_KINDS)[number]> extends never ? true : false;
export const ORACLE_KINDS_COMPLETE: OracleKindsComplete = true;

/** The fixture cases every pack must declare, in the order they are checked. */
export const DAST_FIXTURE_KINDS = ['vulnerable', 'hardened', 'absence'] as const;
export type DastFixtureKind = (typeof DAST_FIXTURE_KINDS)[number];

/**
 * Why a pack was refused, by name.
 *
 * `pack-without-oracle` deliberately reuses the `OracleReason` spelling from
 * `src/oracle/types.ts`: it is the same refusal, seen from the loader instead
 * of from a step that found nothing to judge it with.
 */
export type DastPackIssueCode =
  | 'pack-without-oracle'
  | 'unknown-oracle-kind'
  | 'missing-fixture'
  | 'duplicate-probe-id'
  | 'duplicate-pack-id'
  | 'invalid-pack';

/** One reason a pack was refused. A pack can carry several, and reports all. */
export interface DastPackIssue {
  readonly code: DastPackIssueCode;
  /** What is wrong and what to declare instead, in one readable sentence. */
  readonly message: string;
  /** Dotted path into the pack document, when the issue is about one field. */
  readonly path?: string;
  /** The fixture kind at fault, for `missing-fixture` issues. */
  readonly fixture?: DastFixtureKind;
}

/** One request as a pack declares it. Becomes the matching `AttackProbe` half. */
export interface DastRequestDeclaration {
  readonly method: string;
  readonly path: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}

/**
 * One probe as the pack declares it.
 *
 * Identical in shape to `AttackProbe` except that `class` lives on the pack,
 * not the probe, and `expect` says in words what observation discriminates —
 * the sentence a reviewer reads before trusting the oracle choice. The loader
 * fills `class` in and drops `expect` when it builds the `AttackProbe`.
 */
export interface DastProbeDeclaration {
  readonly id: string;
  readonly oracle: OracleKind;
  readonly request: DastRequestDeclaration;
  /** Second request for differential oracles, or the other identity for state-diff. */
  readonly comparison?: DastRequestDeclaration;
  /** Threshold in ms for `timing` probes; required there, ignored elsewhere. */
  readonly timingThresholdMs?: number;
  /** Declared difference for a differential probe (decision 0039). */
  readonly expectedDifference?: 'structural' | 'content' | 'contains';
  /** The literal a `contains` differential probe looks for (decision 0040). */
  readonly expectedLiteral?: string;
  /** The discriminating observation, stated so a reviewer can check the oracle fits. */
  readonly expect?: string;
}

/** A pack after validation and before the filesystem has had its say. */
export interface DeclaredDastPack {
  readonly id: string;
  readonly version: string;
  /** Attack class, e.g. `open-redirect`. Becomes `AttackProbe.class` on every probe. */
  readonly class: string;
  readonly name?: string;
  /** e.g. `CWE-601`. */
  readonly cwe: string;
  /** OWASP classification when one applies, e.g. `A01:2021-Broken Access Control`. */
  readonly owasp?: string;
  readonly description?: string;
  readonly probes: readonly DastProbeDeclaration[];
  /** Declared fixture paths, relative to the pack directory, one per kind. */
  readonly fixtures: Readonly<Record<DastFixtureKind, string>>;
}

/** The files one fixture kind resolved to on disk. */
export interface DastFixtureSet {
  /** The path as the pack declared it. */
  readonly declared: string;
  /** Absolute path the declaration resolved to. */
  readonly resolved: string;
  /** Non-empty files under `resolved`, sorted. Never empty on a loaded pack. */
  readonly files: readonly string[];
}

/** A loaded pack: probes ready to hand an engagement, fixtures resolved. */
export interface DastPack {
  readonly id: string;
  readonly version: string;
  readonly class: string;
  readonly name?: string;
  readonly cwe: string;
  readonly owasp?: string;
  readonly description?: string;
  /** The probes, with `class` filled in from the pack. Every one carries an oracle. */
  readonly probes: readonly AttackProbe[];
  readonly fixtures: Readonly<Record<DastFixtureKind, DastFixtureSet>>;
  /** Absolute directory the pack was loaded from. */
  readonly directory: string;
  /** Absolute path of the `pack.yaml` (or `pack.yml`) the pack came from. */
  readonly file: string;
}
