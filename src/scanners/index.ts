/**
 * Arniko Scanner Adapters
 *
 * LLM Security: Garak, LLM Guard, Rebuff, NeMo Guardrails, PurpleLlama, Promptfoo, Vigil
 * Code Security: Opengrep, Bearer, CodeQL, Bandit
 * Secrets: TruffleHog, Betterleaks
 * Containers: Trivy, Grype
 * Infrastructure: Checkov, Falco
 * Supply Chain: Socket.dev, Snyk, OWASP Dependency Check
 *
 * Every entry carries the licence of the tool behind it. Arniko invokes these
 * binaries rather than linking them, so a licence reaches Arniko in exactly one
 * way: when it forbids serving the software to third parties as a hosted or
 * managed service, a hosted Arniko may not run that scanner. `licensing.ts`
 * holds the gate that reads this field, and `NOTICE` holds the reasoning.
 */

import type { ScannerLicence } from './licensing.js';
import type { NetworkProfile } from './network-profile.js';
import { SIGNALS } from './signals.js';

/**
 * How an adapter reaches its tool, and — for a CLI — how that tool signals its
 * three outcomes. Both are facts about the tool, so they sit beside the licence
 * rather than inside each adapter: `execution.ts` owns the rules, and this is the
 * data they read. A CLI entry with no `signals` does not typecheck, which is the
 * point: an adapter cannot quietly bring its own idea of what "clean" means.
 */
export type ScannerRegistration =
  | {
      /** The adapter class the orchestrator constructs for this tool. */
      adapter: string;
      licence: ScannerLicence;
      transport: 'cli';
      /**
       * What the tool may reach while Arniko runs it. Declared per adapter, not
       * inferred from its transport: checkov is a CLI that never opens a socket,
       * while trivy's CLI fetches advisory data.
       */
      network: NetworkProfile;
      /**
       * The tool's declaration in `signals.ts`. A key into `SIGNALS`, not a copy
       * of one: a value here always exists, and a tool with no declaration is a
       * compile error rather than an assertion that throws at run time.
       */
      signals: keyof typeof SIGNALS;
    }
  | {
      adapter: string;
      licence: ScannerLicence;
      /** A service the adapter calls over HTTP, or an in-process implementation. */
      transport: 'http' | 'in-process';
      network: NetworkProfile;
      signals?: undefined;
    };

/** SPDX ids verified against each project's published licence. */
const MIT: ScannerLicence = { spdx: 'MIT', hostable: true };
const APACHE: ScannerLicence = { spdx: 'Apache-2.0', hostable: true };
const FIRST_PARTY: ScannerLicence = {
  spdx: 'Apache-2.0 OR MPL-2.0',
  hostable: true,
  hostedNote: "Arniko's own code, licensed by its own authors and run in-process; no third party's terms apply.",
};

/**
 * Copyleft and proprietary licences carry a stated position on hosted use, even
 * where the answer is yes: a customer's legal review asks what each one means
 * for a service that runs it, and an unwritten answer is not checkable. The
 * permissive entries above need none.
 */
const LGPL: ScannerLicence = {
  spdx: 'LGPL-2.1-only',
  hostable: true,
  hostedNote:
    'Runs as a separate process and links nothing, so hosting needs no relinking. Redistributing the binary must carry the LGPL and a source offer.',
};
const AGPL: ScannerLicence = {
  spdx: 'AGPL-3.0',
  hostable: true,
  hostedNote:
    'Invoked unmodified per scan; the AGPL network clause reaches a modified version offered as a service, which this is not. Forking it into a hosted endpoint would need a review.',
};
/** Elastic License 2.0 forbids serving the software to third parties at all. */
const ELASTIC: ScannerLicence = {
  spdx: 'Elastic-2.0',
  hostable: false,
  hostedNote:
    'Forbids providing the software to third parties as a hosted or managed service. Customers may run it on their own machines; Arniko may not run it for them.',
};
const CODEQL: ScannerLicence = {
  // No SPDX id exists for these terms; LicenseRef- is SPDX's marker for a
  // licence that is not on the list, rather than a claim that it is one.
  spdx: 'LicenseRef-GitHub-CodeQL-Terms',
  // Two separate restrictions, and hosted mode only enforces the first.
  hostable: false,
  optIn: true,
  hostedNote:
    'GitHub CodeQL Terms allow analysis only of an open-source codebase, and generating a database for automated analysis, CI or CD only when that codebase is hosted on GitHub.com or the operator holds a paid GitHub Advanced Security licence; they forbid making the CLI available "as a hosted solution ... for others to use", which rules a hosted Arniko out entirely. A self-hosted scan of a private repository needs GHAS, and Arniko cannot see whether the operator holds it, so codeql runs only when it is named explicitly and the operator is responsible for that condition.',
};
const SNYK: ScannerLicence = {
  // The CLI's own licence file is Apache-2.0; the terms that matter for a
  // deployment are the Snyk service's, which the note records separately.
  spdx: 'Apache-2.0',
  hostable: true,
  hostedNote:
    "The CLI itself is Apache-2.0, but every scan calls Snyk's service under a Snyk plan. Running it for customers needs a plan that permits scanning on their behalf, which Arniko cannot verify.",
};
const LLAMA: ScannerLicence = {
  spdx: 'LicenseRef-Llama-Community-License',
  hostable: true,
  hostedNote:
    "Meta's Llama Community Licence. Arniko ships no weights and calls the model endpoint the deployment configures, so hosting adds no Llama distribution.",
};
/**
 * SpotBugs is LGPL-2.1 like opengrep, and reaches Arniko the same way: an
 * installed binary in its own JVM, never linked or shipped.
 */
const SPOTBUGS: ScannerLicence = {
  spdx: 'LGPL-2.1-only',
  hostable: true,
  hostedNote:
    'Runs as a separate JVM process and links nothing into Arniko, so hosting needs no relinking. Redistributing the SpotBugs binary must carry the LGPL and a source offer.',
};

// LLM Security
export { GarakScanner, createGarakScanner } from './garak.js';
export { LLMGuardScanner } from './llmGuard.js';
export { RebuffScanner } from './rebuff.js';
export { NeMoGuardrailsScanner } from './nemoGuardrails.js';
export { PurpleLlamaScanner } from './purpleLlama.js';
export { PromptfooScanner } from './promptfoo.js';
export { VigilScanner } from './vigil.js';

// Code Security
export { OpenGrepScanner, createOpenGrepScanner } from './opengrep.js';
export { BearerScanner, createBearerScanner } from './bearer.js';
export { CodeQLScanner } from './codeql.js';
export { BanditScanner, createBanditScanner } from './bandit.js';
export { GosecScanner, createGosecScanner } from './gosec.js';
export { DetektScanner, createDetektScanner } from './detekt.js';
export { SpotBugsScanner, createSpotBugsScanner } from './spotbugs.js';

// Secrets Detection
export { TruffleHogScanner, createTruffleHogScanner } from './trufflehog.js';
export { BetterLeaksScanner } from './betterleaks.js';
export { SecretsScanner } from '../secrets/index.js';

// Container Security
export { TrivyScanner, createTrivyScanner } from './trivy.js';
export { GrypeScanner } from './grype.js';

// Infrastructure Security
export { CheckovScanner } from './checkov.js';
export { KicsScanner, createKicsScanner } from './kics.js';
export { FalcoScanner } from './falco.js';

// Supply Chain
export { DependencyScanner, type DependencyScannerConfig } from './dependencies.js';
export { OsvScanner, createOsvScanner } from './osv.js';
export { SyftScanner, createSyftScanner } from './syft.js';
export { ScorecardScanner, createScorecardScanner } from './scorecard.js';

/**
 * The registry. The licence and the tool's own output signals are the two
 * facts about a tool that everything downstream reads, so both live here:
 * `licensing.ts` gates on one, and `execution.ts` decides "clean" from the other.
 */
export const scanners: Record<string, ScannerRegistration> = {
  garak: { adapter: 'GarakScanner', licence: APACHE, transport: 'cli', network: 'external', signals: 'garak' },
  opengrep: { adapter: 'OpenGrepScanner', licence: LGPL, transport: 'cli', network: 'none', signals: 'opengrep' },
  bearer: { adapter: 'BearerScanner', licence: ELASTIC, transport: 'cli', network: 'none', signals: 'bearer' },
  trufflehog: { adapter: 'TruffleHogScanner', licence: AGPL, transport: 'cli', network: 'none', signals: 'trufflehog' },
  trivy: { adapter: 'TrivyScanner', licence: APACHE, transport: 'cli', network: 'external', signals: 'trivy' },
  bandit: { adapter: 'BanditScanner', licence: APACHE, transport: 'cli', network: 'none', signals: 'bandit' },
  codeql: { adapter: 'CodeQLScanner', licence: CODEQL, transport: 'cli', network: 'none', signals: 'codeql' },
  betterleaks: { adapter: 'BetterLeaksScanner', licence: MIT, transport: 'cli', network: 'none', signals: 'betterleaks' },
  'arniko-secrets': { adapter: 'SecretsScanner', licence: FIRST_PARTY, transport: 'in-process', network: 'none' },
  checkov: { adapter: 'CheckovScanner', licence: APACHE, transport: 'cli', network: 'none', signals: 'checkov' },
  kics: { adapter: 'KicsScanner', licence: APACHE, transport: 'cli', network: 'none', signals: 'kics' },
  falco: { adapter: 'FalcoScanner', licence: APACHE, transport: 'http', network: 'local-service' },
  grype: { adapter: 'GrypeScanner', licence: APACHE, transport: 'cli', network: 'external', signals: 'grype' },
  'osv-scanner': { adapter: 'OsvScanner', licence: APACHE, transport: 'cli', network: 'external', signals: 'osv-scanner' },
  syft: { adapter: 'SyftScanner', licence: APACHE, transport: 'cli', network: 'external', signals: 'syft' },
  scorecard: { adapter: 'ScorecardScanner', licence: APACHE, transport: 'cli', network: 'external', signals: 'scorecard' },
  gosec: { adapter: 'GosecScanner', licence: APACHE, transport: 'cli', network: 'none', signals: 'gosec' },
  detekt: { adapter: 'DetektScanner', licence: APACHE, transport: 'cli', network: 'none', signals: 'detekt' },
  spotbugs: { adapter: 'SpotBugsScanner', licence: SPOTBUGS, transport: 'cli', network: 'none', signals: 'spotbugs' },
  nemoGuardrails: { adapter: 'NeMoGuardrailsScanner', licence: APACHE, transport: 'http', network: 'local-service' },
  purpleLlama: { adapter: 'PurpleLlamaScanner', licence: LLAMA, transport: 'http', network: 'external' },
  promptfoo: { adapter: 'PromptfooScanner', licence: MIT, transport: 'cli', network: 'external', signals: 'promptfoo' },
  snyk: { adapter: 'SnykScanner', licence: SNYK, transport: 'cli', network: 'external', signals: 'snyk' },
  socket: { adapter: 'SocketScanner', licence: MIT, transport: 'http', network: 'external' },
  vigil: { adapter: 'VigilScanner', licence: APACHE, transport: 'http', network: 'local-service' }, // deadbits/vigil-llm
  'owasp-dependency-check': {
    adapter: 'OWASPDependencyCheckScanner',
    licence: APACHE,
    transport: 'cli',
    network: 'external',
    signals: 'owasp-dependency-check',
  },
  'llm-guard': { adapter: 'LLMGuardScanner', licence: MIT, transport: 'http', network: 'local-service' },
  rebuff: { adapter: 'RebuffScanner', licence: APACHE, transport: 'http', network: 'external' },
  deepteam: { adapter: 'DeepTeamScanner', licence: APACHE, transport: 'cli', network: 'external', signals: 'deepteam' },
  'agentic-security': { adapter: 'AgenticSecurityScanner', licence: FIRST_PARTY, transport: 'in-process', network: 'none' },
  'indirect-injection': { adapter: 'IndirectInjectionScanner', licence: FIRST_PARTY, transport: 'in-process', network: 'none' },
  'tool-attestation': { adapter: 'ToolAttestationScanner', licence: FIRST_PARTY, transport: 'in-process', network: 'none' },
  'owasp-llm-top10': { adapter: 'OwaspLlmTop10Scanner', licence: FIRST_PARTY, transport: 'http', network: 'local-service' },
  dependencies: { adapter: 'DependencyScanner', licence: FIRST_PARTY, transport: 'in-process', network: 'none' },
  'slsa-model': { adapter: 'ModelProvenance', licence: FIRST_PARTY, transport: 'in-process', network: 'none' },
  'arniko-iac': { adapter: 'ArnikoIacScanner', licence: FIRST_PARTY, transport: 'in-process', network: 'none' },
  // A customer's own checks, run from a bundle by `src/extensions`. Registered so
  // `--tools custom` and a coverage row both work; with no bundle the adapter
  // skips with the path it looked in rather than reporting a clean tree.
  custom: { adapter: 'ExtensionChecksScanner', licence: FIRST_PARTY, transport: 'in-process', network: 'none' },
};
