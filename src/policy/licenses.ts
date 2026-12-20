/**
 * The licence gate, folded into the policy engine as one more section.
 *
 * A policy file answers more than one question about one tree. `arniko policy
 * check` reads a findings document; `arniko licenses` reads the components'
 * declared licences. Both are decisions about the same build, so they belong in
 * one document rather than in two files that can drift apart:
 *
 *     {
 *       "schema": "arniko.policy/1",
 *       "maxSeverity": "high",
 *       "licenses": { "deny": ["AGPL-3.0-only"], "failOnReview": true }
 *     }
 *
 * The section is the licence policy's own vocabulary, read by the same parser
 * (`readLicensePolicySection`) and decided by the same evaluator
 * (`evaluateLicensePolicy`). This module is the join, not a second opinion: it
 * resolves the section, applies the command-line overrides and names the
 * outcome `pass`, `warn`, `fail` or `error`. The exit code stays the licence
 * gate's 0/1/2 contract, so `warn` exits 0.
 *
 * A policy file with no `licenses` section uses the built-in licence policy and
 * says so in the decision's warnings. That is the fallback for every policy
 * written before the section existed: adding the section is additive, and an
 * old file keeps gating exactly what it gated.
 */

import type { LicenseReport } from '../compliance/license/analyze.js';
import {
  defaultLicensePolicy,
  evaluateLicensePolicy,
  LICENSE_POLICY_SCHEMA,
  licensePolicyFromSection,
  licensePolicySectionOf,
  LicensePolicyError,
  parseLicensePolicy,
  type LicensePolicy,
  type LicensePolicyDecision,
  type LicensePolicySection,
} from '../compliance/license/policy.js';
import { parsePolicy } from './engine.js';
import {
  POLICY_LICENSE_DECISION_SCHEMA,
  POLICY_SCHEMA,
  type PolicyLicenseDecision,
  type PolicyLicenseStatus,
} from './types.js';

/** A policy file that can be read by the licence gate, and the section it carries. */
export interface LicensePolicySource {
  /** The section, or null when the file is a unified policy without one. */
  section: LicensePolicySection | null;
  /** The file the section came from. */
  policyPath: string;
  /** The schema the file declared. */
  schema: typeof POLICY_SCHEMA | typeof LICENSE_POLICY_SCHEMA;
  /** Where the section was read from: `${path}#licenses`, or the standalone path. */
  sectionPath: string;
  /** False only for a unified policy with no `licenses` section. */
  sectionPresent: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Reads either policy file the licence gate accepts.
 *
 * `arniko.policy/1` is the unified document, and its `licenses` section is the
 * one this module decides. `arniko.license-policy/1` is the standalone file the
 * ARN-13 gate shipped; it still validates and still means the same thing, so a
 * pipeline does not have to migrate to keep its licence gate.
 *
 * The schema is read before the parse so the error names both accepted shapes
 * rather than reporting one schema's fields as unknown in the other document.
 */
export function readLicensePolicy(text: string, path: string): LicensePolicySource {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new LicensePolicyError(path, [
      `the file is not JSON: ${error instanceof Error ? error.message : String(error)}`,
    ]);
  }
  const schema = isRecord(raw) ? raw.schema : undefined;

  if (schema === POLICY_SCHEMA) {
    const policy = parsePolicy(text, path);
    if (policy.licenses === null) {
      return { section: null, policyPath: path, sectionPath: path, schema, sectionPresent: false };
    }
    return { section: policy.licenses, policyPath: path, sectionPath: `${path}#licenses`, schema, sectionPresent: true };
  }

  if (schema === LICENSE_POLICY_SCHEMA) {
    const policy = parseLicensePolicy(text, path);
    return {
      section: licensePolicySectionOf(policy),
      policyPath: path,
      sectionPath: path,
      schema,
      sectionPresent: true,
    };
  }

  throw new LicensePolicyError(path, [
    `schema: expected "${POLICY_SCHEMA}" or "${LICENSE_POLICY_SCHEMA}", found ${JSON.stringify(schema ?? null)}`,
  ]);
}

export interface EvaluateLicensesOptions {
  /** The section the policy file carried. Null or absent uses the built-in policy. */
  section?: LicensePolicySection | null;
  /** The file the section came from, for the decision and its warnings. */
  policyPath?: string | null;
  /** Where inside that file the section lives. `${policyPath}#licenses` for a unified file. */
  sectionPath?: string | null;
  /** The clock for expiring boundary exceptions, so a decision can be reproduced. */
  now?: Date;
  /** `--include-dev` / `--no-dev` override the policy for this run. */
  includeDev?: boolean | null;
  /** `--fail-on-review` overrides the policy for this run. */
  failOnReview?: boolean | null;
}

function statusOf(decision: LicensePolicyDecision): PolicyLicenseStatus {
  if (decision.exitCode === 2) return 'error';
  if (decision.exitCode === 1) return 'fail';
  if (decision.counts.review > 0 || decision.counts.deny > 0) return 'warn';
  return 'pass';
}

/**
 * The licence decision, with the policy engine's status vocabulary.
 *
 * One evaluator, two readers: `arniko licenses` calls this with the policy file,
 * and a pipeline can call it with the same section and get the same decision.
 * An unreadable report is `error` (exit 2), never a pass — the licence gate's
 * fail-closed rule, kept here because this is where the gate now lives.
 */
export function evaluateLicenses(
  report: LicenseReport,
  options: EvaluateLicensesOptions = {},
): PolicyLicenseDecision {
  const now = options.now ?? new Date();
  const section = options.section ?? null;
  const sectionPath = options.sectionPath ?? options.policyPath ?? null;
  const policy: LicensePolicy = section === null
    ? defaultLicensePolicy()
    : licensePolicyFromSection(section, sectionPath);

  if (options.includeDev !== null && options.includeDev !== undefined) policy.includeDev = options.includeDev;
  if (options.failOnReview !== null && options.failOnReview !== undefined) policy.failOnReview = options.failOnReview;

  const decision = evaluateLicensePolicy(report, policy, { now });
  const warnings = [...decision.warnings];
  if (section === null && options.policyPath) {
    warnings.push(
      `the policy at ${options.policyPath} states no licenses section, so the built-in licence policy was used`,
    );
  }

  return {
    ...decision,
    schema: POLICY_LICENSE_DECISION_SCHEMA,
    status: statusOf(decision),
    policyPath: options.policyPath ?? decision.policyPath,
    sectionPath: decision.policyPath,
    warnings,
  };
}
