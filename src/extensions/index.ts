/**
 * The extension SDK's public surface.
 *
 * A check author imports from here and needs nothing else:
 *
 * ```ts
 * import { defineCheck } from '@dirgha/arniko/extensions';
 *
 * export default defineCheck({
 *   id: 'acme/no-tenant-id-in-logs',
 *   name: 'Tenant id written to the log',
 *   severity: 'medium',
 *   sdk: '^1.0.0',
 *   async run(ctx) {
 *     for (const file of await ctx.files.glob('src/**\/*.ts')) {
 *       const lines = (await ctx.files.read(file)).split('\n');
 *       lines.forEach((line, index) => {
 *         if (/tenantId/.test(line) && /log\./.test(line)) {
 *           ctx.report({ file, line: index + 1, evidence: line.trim() });
 *         }
 *       });
 *     }
 *   },
 * });
 * ```
 */

export {
  CHECK_DOCUMENT_VERSION,
  CHECK_DOCUMENT_VERSIONS,
  DEPRECATIONS,
  EXPERIMENTAL_API,
  EXTENSION_SDK_VERSION,
  PLUGIN_SDK_RANGE,
  RULES_DOCUMENT_VERSION,
  RULES_DOCUMENT_VERSIONS,
  STABLE_API,
  compatibilityStatement,
  documentVersionSupported,
  ruleDocumentVersionSupported,
  satisfies,
  type SdkStatement,
} from './compat.js';
export { compileGlob } from './glob.js';
export { BinaryFileError, FileSet, UnreadableFileError } from './files.js';
export { defineCheck, evaluatePlugin, IncompatibleSdkError, loadPlugin, PluginLoadError } from './plugin.js';
export {
  parseRuleCollection,
  resolveRuleLanguage,
  RULE_LANGUAGES,
  type RuleCollectionOutcome,
  type RuleLanguage,
} from './rules.js';
export { parseCheckDocument, validatePlugin } from './spec.js';
export {
  CheckSetError,
  isCheckFile,
  loadCheckSet,
  runCheckSet,
  type CheckSet,
  type LoadCheckSetOptions,
  type RunOptions,
} from './runner.js';
export { runHarness, type ConformanceResult, type ExampleResult, type HarnessReport } from './harness.js';
export { handleCheckCommand } from './cli.js';
export { loadIacFile, runIacPack, type IacExample, type IacPackFile } from './iac.js';
export type {
  CheckContext,
  CheckExample,
  CheckIssue,
  CheckOutcome,
  CheckRun,
  CheckStatus,
  DeclarativeCheck,
  ExpectedFinding,
  PluginDefinition,
  PluginFinding,
  RuleCollection,
  TextCondition,
} from './types.js';
