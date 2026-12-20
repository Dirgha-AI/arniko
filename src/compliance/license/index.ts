/**
 * Licence compliance: SPDX normalization, the findings class and the policy
 * gate.
 *
 * The entry points are `analyzeLicenses` (components to classes and findings),
 * `parseLicensePolicy` and `evaluateLicensePolicy` (the declarative gate), and
 * `handleLicensesCommand` (the CLI). The SPDX reader and the SBOM document
 * reader are exported too, because they are the two places a caller is likely
 * to want on their own.
 */

export {
  analyzeLicenses,
  LICENSE_CLASSES,
  LICENSE_FINDING_KINDS,
  LICENSE_REPORT_SCHEMA,
  type LicenseClass,
  type LicenseClassCounts,
  type LicenseComponent,
  type LicenseDeprecation,
  type LicenseFinding,
  type LicenseFindingKind,
  type LicenseReport,
} from './analyze.js';
export {
  defaultLicensePolicy,
  evaluateLicensePolicy,
  LICENSE_DECISION_SCHEMA,
  LICENSE_EXIT,
  LICENSE_POLICY_SCHEMA,
  LicensePolicyError,
  licensePolicyFromSection,
  licensePolicySectionOf,
  parseLicensePolicy,
  readLicensePolicySection,
  type EvaluateOptions,
  type LicenseAction,
  type LicenseBoundaryException,
  type LicenseExitCode,
  type LicensePolicy,
  type LicensePolicyCounts,
  type LicensePolicyDecision,
  type LicensePolicyOutcome,
  type LicensePolicySection,
  type LicenseProblem,
} from './policy.js';
export {
  renderLicenseJson,
  renderLicenseMarkdown,
  renderLicenseSummary,
  renderLicenseTable,
} from './report.js';
export {
  fromInventory,
  fromSbomDocument,
  LicenseSourceError,
  readSbomFile,
  type LicenseComponentInput,
  type LicenseInput,
  type LicenseScope,
  type LicenseUnresolved,
} from './sbom-input.js';
export {
  alternativeFamily,
  bestAlternativeFamily,
  familyOf,
  normalizeException,
  normalizeLicenseId,
  parseSpdxExpression,
  renderAlternative,
  SpdxSyntaxError,
  type LicenseFamily,
  type LicenseNode,
  type LicenseTerm,
  type NormalizedLicenseId,
  type ParsedLicenseExpression,
} from './spdx.js';
export { handleLicensesCommand } from './cli.js';
