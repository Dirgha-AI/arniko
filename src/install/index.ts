/**
 * `src/install/` — placing Arniko's guidance and hooks into an agent harness.
 *
 * The public surface is the plan/apply pair, the config reader, the trust store
 * and the hook decision. The intermediate helpers are exported because each one
 * is a rule about ownership or a verdict that is worth testing on its own.
 */

export {
  AGENT_HOSTS,
  ARTIFACT_KINDS,
  CONFIG_PATH,
  CONFIG_VERSION,
  HOOK_KINDS,
  HOOKS_DIR,
  INSTALL_VERSION,
  LOCK_PATH,
  RECEIPTS_DIR,
  STATE_DIR,
  TRUST_PATH,
  TRUST_VERSION,
  type AgentHost,
  type ArtifactKind,
  type CustomScanner,
  type FileFormat,
  type HookKind,
  type InstallConfig,
  type InstallLock,
  type InstallOptions,
  type InstallPlan,
  type InstallReport,
  type LockFileRecord,
  type PlanAction,
  type PlanEntry,
  type PlannedArtifact,
  type TrustRecord,
  type TrustStore,
  type TrustedScanners,
} from './types.js';
export {
  CONFIG_HOOKS,
  CONFIG_SEVERITIES,
  ConfigError,
  CustomScannerSchema,
  InstallConfigSchema,
  TrustStoreSchema,
  approveScanner,
  defaultConfig,
  emptyTrust,
  parseConfig,
  parseConfigJson,
  parseTrust,
  scannerDigest,
  trustedScanners,
  type ConfigIssue,
  type ConfigRead,
} from './config.js';
export {
  HOST_NAMES,
  hostAgentSurface,
  hostArtifacts,
  hostLabel,
  resolveHost,
  type HostArtifacts,
  type HostOptions,
} from './hosts.js';
export {
  AGENT_RUNNER,
  PRE_PUSH_RUNNER,
  decideHook,
  hookRunner,
  openCodePlugin,
  prePushShim,
  verdictForExit,
  type HookDecision,
  type HookOutcome,
} from './hooks.js';
export {
  PlanError,
  actionLabel,
  deepEqual,
  findGitHooks,
  flattenPatch,
  getAt,
  planExitCode,
  planInstall,
  planUninstall,
  projectPath,
  readLock,
  serialize,
  stamp,
  type InstallPlanInput,
} from './plan.js';
export { applyInstall, removeConfigIfUnused, removeFile } from './apply.js';
export { handleInstallCommand, INSTALL_HOSTS } from './cli.js';
