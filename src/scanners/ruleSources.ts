/**
 * Every rule set Arniko's detection can come from, and the gate that decides
 * which of them may run.
 *
 * A rule set is not a scanner. Arniko may invoke a scanner CLI as a separate
 * process without its licence reaching the product, but the *rules* a scanner
 * applies are the detection itself: a finding that fires from someone else's
 * rule is that rule's expression, and shipping it has to be permitted. Two
 * consequences, and both are the reason this file exists:
 *
 * 1. **A licence that forbids selling the rules forbids shipping them.**
 *    `semgrep/semgrep-rules` and `opengrep/opengrep-rules` — behind every `p/…`
 *    reference — are LGPL-2.1 *plus Commons Clause v1.0*. The clause withholds
 *    the right to sell a product whose value derives substantially from the
 *    rules, so Arniko may neither bundle them nor run them on its own
 *    infrastructure for a customer. They are therefore opt-in, fetched by the
 *    operator under the operator's own acceptance of the terms, and never part
 *    of what a default install uses.
 * 2. **A rule set that is fetched is not a rule set an air-gapped install
 *    has.** `p/…` resolves over the network at scan time, so the same code that
 *    is a licence problem on a connected machine finds nothing at all on an
 *    isolated one. What a default install uses is therefore our own rules,
 *    which live in this package and work with no network.
 *
 * The licence gate is `licensing.ts`, unchanged: `hostable: false` is the same
 * field a scanner's registration carries, and `ARNIKO_DEPLOYMENT=hosted` reads
 * it the same way. What is new here is only the extra questions a rule set asks
 * — may these be redistributed with the product, may a customer use them
 * commercially — and the fact that every finding records which source it came
 * from so a customer's legal review can check the answer per detection.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { blockedReason, deploymentFrom, type Deployment, type ScannerLicence } from './licensing.js';
import type { RuleProvenance } from '../types/index.js';

export type RuleOrigin = 'first-party' | 'registry' | 'operator';

/**
 * A language a pack is written for.
 *
 * A pack that names one is applied only when the scan's target holds a file of
 * that language, because a pack that cannot match costs an engine invocation
 * and finds nothing. A pack with no language covers many and is always applied.
 */
export type LanguageId = 'python' | 'java';

/** The licence questions a rule set asks, on top of the scanner gate's own. */
export interface RuleSourceLicence extends ScannerLicence {
  /** May Arniko ship these rules inside its own package? */
  redistributable: boolean;
  /** May a customer use them as part of their own commercial work? */
  commercialUse: boolean;
}

export interface RuleSource {
  /** Stable id: what the operator names, and what a finding records. */
  id: string;
  /** One line for documentation and for the skip reason. */
  label: string;
  origin: RuleOrigin;
  /** The `--config` reference: a path inside this package, or a registry id. */
  locator: string;
  /** Where the rules were written, for sources that are not ours. */
  upstream?: { name: string; url: string };
  licence: RuleSourceLicence;
  /** True when the rules travel in this package and need no network. */
  bundled: boolean;
  /**
   * True when the operator must name the source *and* accept its terms before
   * it runs. Our own rules and the ones an operator supplies need neither.
   */
  optIn: boolean;
  /**
   * What an install with no network gets from this source. `unavailable` means
   * the engine fetches the rules at scan time and cannot.
   */
  offline: 'available' | 'unavailable';
  /** The classes this set is claimed to cover, so the claim is checkable. */
  covers?: readonly string[];
  /**
   * The language this pack is written for, when it is written for one.
   *
   * The adapter asks the target which languages it holds before it starts and
   * leaves out a pack whose language is not there; see
   * `src/scanners/languageCensus.ts`. `absent` is the only answer that drops a
   * pack, so an unreadable tree keeps every pack.
   */
  language?: LanguageId;
}

/** Namespace every first-party rule id carries: `arniko.<class>.<language>`. */
export const FIRST_PARTY_PREFIX = 'arniko.';

/** The Python web pack, beside the shared one. */
export const PYTHON_WEB_LOCATOR = 'rules/python-web';
export const PYTHON_WEB_SOURCE_ID = 'arniko-python-web';

/** The Java web pack: the classes the shared one has no language-wide form of. */
export const JAVA_WEB_LOCATOR = 'rules/java-web';
export const JAVA_WEB_SOURCE_ID = 'arniko-java-web';

/** Extra clean-room rules, opt-in so the pinned default digests do not move. */
export const SECURITY_EXTRA_LOCATOR = 'rules/security-extra';
export const SECURITY_EXTRA_SOURCE_ID = 'arniko-extra';

/** Clean-room rules for AI agent and MCP server code, opt-in like the extra pack. */
export const AGENTIC_LOCATOR = 'rules/agentic';
export const AGENTIC_SOURCE_ID = 'arniko-agentic';


/** The rules that ship with the product, relative to the package root. */
export const FIRST_PARTY_LOCATOR = 'rules/first-party';

/** Names the rule sources an operator wants instead of the default pack. */
export const RULE_SOURCES_ENV = 'ARNIKO_RULES_SOURCES';

/**
 * The operator's acceptance of an upstream set's terms. It names the sources,
 * because a boolean would let one acknowledgement cover a set nobody read.
 */
export const RULE_TERMS_ENV = 'ARNIKO_ACCEPT_RULE_TERMS';

/** The classes the first-party pack covers today, and nothing else. */
export const FIRST_PARTY_CLASSES = [
  'command-injection',
  'sql-injection',
  'path-traversal',
  'deserialization',
  'hardcoded-credentials',
  'weak-crypto',
] as const;

export type FirstPartyClass = (typeof FIRST_PARTY_CLASSES)[number];

/**
 * The classes that are about a web framework rather than a language.
 *
 * Java covers them from this pack; Python covers them from `arniko-python-web`.
 * JavaScript covers none of them yet, and the per-language map below says so
 * rather than letting the absence look like coverage.
 */
export const FIRST_PARTY_WEB_CLASSES = [
  'xss',
  'weak-randomness',
  'trust-boundary',
  'insecure-cookie',
  'ldap-injection',
  'xpath-injection',
] as const;

/**
 * The languages a pack exists for, one file each under `rules/first-party/`.
 *
 * A language joins this list when its pack ships. The coverage test reads it,
 * so a pack whose language is missing here fails rather than passing unread.
 */
export type FirstPartyLanguage =
  | 'javascript'
  | 'python'
  | 'java'
  | 'go'
  | 'ruby'
  | 'php'
  | 'c'
  | 'kotlin'
  | 'scala'
  | 'csharp'
  | 'swift';

/**
 * What the shared pack claims, language by language.
 *
 * `FIRST_PARTY_CLASSES` is the set every supported language carries. A language
 * that also carries the web classes says so here, so "covers every class it
 * claims" is a statement about one language at a time rather than an average
 * across three.
 */
export const FIRST_PARTY_CLASSES_BY_LANGUAGE: Readonly<Record<FirstPartyLanguage, readonly string[]>> = {
  javascript: FIRST_PARTY_CLASSES,
  python: FIRST_PARTY_CLASSES,
  java: [...FIRST_PARTY_CLASSES, ...FIRST_PARTY_WEB_CLASSES],
  csharp: FIRST_PARTY_CLASSES,
  go: [...FIRST_PARTY_CLASSES, 'template-injection', 'insecure-tls'],
  ruby: [...FIRST_PARTY_CLASSES, 'code-injection', 'mass-assignment'],
  php: [...FIRST_PARTY_CLASSES, 'code-injection', 'file-inclusion'],
  c: [...FIRST_PARTY_CLASSES, 'buffer-overflow', 'format-string'],
  kotlin: [...FIRST_PARTY_CLASSES, 'weak-randomness', 'insecure-tls'],
  scala: [...FIRST_PARTY_CLASSES, 'xxe', 'weak-randomness'],
  swift: FIRST_PARTY_CLASSES,
};

/**
 * The classes the Java web pack covers.
 *
 * Separate from `FIRST_PARTY_WEB_CLASSES` for the reason the Python pack is
 * separate from the shared one: `csrf-disabled` is a Spring `HttpSecurity`
 * call and `jwt-none-algorithm` is a library decision, and neither has a
 * meaning outside a JVM web service. None of them is measured by OWASP
 * Benchmark Java, which is why the first count of this pack on that suite is
 * zero findings rather than a detection rate.
 */
export const JAVA_WEB_CLASSES = [
  'null-cipher',
  'rsa-no-padding',
  'short-rsa-key',
  'hardcoded-crypto-key',
  'constant-gcm-nonce',
  'jwt-none-algorithm',
  'jwt-unverified-parse',
  'jwt-hardcoded-secret',
  'csrf-disabled',
  'permit-all-requests',
  'security-ignored',
  'documentbuilder-xxe',
  'saxparser-xxe',
  'xmlinputfactory-xxe',
  'ssrf-request-url',
] as const;

/**
 * The classes the Python web pack covers.
 *
 * A separate pack rather than more rules in `first-party/`, because these are
 * classes a web framework has and a language does not: `xpath-injection` has a
 * meaning in Flask and none in a Java batch job. The shared pack's contract is
 * that every class it claims holds in every language it supports, and a
 * Python-only class would break it. `arniko-crypto-java` is the same decision
 * made for Java.
 */
export const PYTHON_WEB_CLASSES = [
  'weak-randomness',
  'xpath-injection',
  'ldap-injection',
  'trust-boundary',
  'code-injection',
  'open-redirect',
  'insecure-cookie',
  'xxe',
  'xss',
] as const;

/**
 * The classes the agentic pack covers.
 *
 * These are about the agent runtime rather than a language: an MCP tool
 * handler that shells out, fetches a caller-chosen URL, returns the process
 * environment or a whole file, a config that hardcodes a credential, a model
 * response that reaches `eval`, and a tool description that carries an
 * instruction aimed at the model.
 */
export const AGENTIC_CLASSES = [
  'mcp-command-injection',
  'mcp-ssrf',
  'mcp-credential-in-response',
  'mcp-unsanitized-return',
  'mcp-hardcoded-config-secret',
  'llm-output-to-exec',
  'mcp-tool-poisoning',
] as const;

/**
 * LGPL-2.1 with Commons Clause v1.0, read from each repository's own LICENSE
 * on 24 November 2026. Commons Clause is not an SPDX-listed licence, so it is
 * written as a LicenseRef rather than claimed to be one.
 */
const COMMONS_CLAUSE: RuleSourceLicence = {
  spdx: 'LGPL-2.1-only AND LicenseRef-Commons-Clause-1.0',
  redistributable: false,
  // A customer running the rules over their own code is not the sale the
  // clause withholds; selling a product built on them is.
  commercialUse: true,
  hostable: false,
  hostedNote:
    'The Commons Clause withholds the right to sell a product whose value derives substantially from these rules, which is what a hosted Arniko running them for a customer would be. A customer who accepts the terms may run them on their own machines.',
};

const FIRST_PARTY: RuleSourceLicence = {
  spdx: 'Apache-2.0 OR MPL-2.0',
  redistributable: true,
  commercialUse: true,
  hostable: true,
  hostedNote: "Arniko's own rules, licensed by their authors under the product licence; nothing third-party applies.",
};

/** Rules the operator supplied. Arniko can see the path and nothing else. */
const OPERATOR: RuleSourceLicence = {
  spdx: 'LicenseRef-Operator-Supplied',
  redistributable: false,
  commercialUse: true,
  hostable: false,
  hostedNote:
    'Supplied by the operator and accepted by them; Arniko cannot verify what rules a path holds, so a hosted deployment does not run them. A self-hosted install, which is how Arniko is sold, runs them under the operator’s own acceptance.',
};

function registrySource(
  id: string,
  label: string,
  locator: string,
  covers: readonly string[] | undefined
): RuleSource {
  return {
    id,
    label,
    origin: 'registry',
    locator,
    upstream: { name: 'Semgrep registry', url: 'https://semgrep.dev/registry' },
    licence: COMMONS_CLAUSE,
    bundled: false,
    optIn: true,
    offline: 'unavailable',
    ...(covers ? { covers } : {}),
  };
}

/**
 * The registry. Every rule set the product can use, with the licence facts a
 * legal review asks for, and how to reach it.
 */
export const RULE_SOURCES: Record<string, RuleSource> = {
  'arniko-core': {
    id: 'arniko-core',
    label: 'Arniko first-party rules',
    origin: 'first-party',
    locator: FIRST_PARTY_LOCATOR,
    licence: FIRST_PARTY,
    bundled: true,
    optIn: false,
    offline: 'available',
    covers: FIRST_PARTY_CLASSES,
  },
  'arniko-python-web': {
    id: 'arniko-python-web',
    label: 'Arniko first-party rules for Python web applications',
    origin: 'first-party',
    locator: PYTHON_WEB_LOCATOR,
    licence: FIRST_PARTY,
    bundled: true,
    optIn: false,
    offline: 'available',
    covers: PYTHON_WEB_CLASSES,
    language: 'python',
  },
  'arniko-java-web': {
    id: 'arniko-java-web',
    label: 'Arniko first-party rules for Java web applications',
    origin: 'first-party',
    locator: JAVA_WEB_LOCATOR,
    licence: FIRST_PARTY,
    bundled: true,
    optIn: false,
    offline: 'available',
    covers: JAVA_WEB_CLASSES,
    language: 'java',
  },
  'arniko-extra': {
    id: 'arniko-extra',
    label: 'Arniko first-party extra rules for JavaScript and Python',
    origin: 'first-party',
    locator: SECURITY_EXTRA_LOCATOR,
    licence: FIRST_PARTY,
    bundled: true,
    optIn: false,
    offline: 'available',
    covers: ['insecure-tls', 'ssrf-request-url'],
  },
  'arniko-agentic': {
    id: 'arniko-agentic',
    label: 'Arniko first-party rules for AI agents and MCP servers',
    origin: 'first-party',
    locator: AGENTIC_LOCATOR,
    licence: FIRST_PARTY,
    bundled: true,
    optIn: false,
    offline: 'available',
    covers: AGENTIC_CLASSES,
  },
  'semgrep-security-audit': registrySource('semgrep-security-audit', 'Semgrep `p/security-audit`', 'p/security-audit', [
    'command-injection',
    'sql-injection',
    'path-traversal',
    'deserialization',
    'weak-crypto',
  ]),
  'semgrep-secrets': registrySource('semgrep-secrets', 'Semgrep `p/secrets`', 'p/secrets', [
    'hardcoded-credentials',
  ]),
  'semgrep-owasp-top-ten': registrySource('semgrep-owasp-top-ten', 'Semgrep `p/owasp-top-ten`', 'p/owasp-top-ten', undefined),
  'semgrep-javascript': registrySource('semgrep-javascript', 'Semgrep `p/javascript`', 'p/javascript', undefined),
  'semgrep-typescript': registrySource('semgrep-typescript', 'Semgrep `p/typescript`', 'p/typescript', undefined),
  'semgrep-python': registrySource('semgrep-python', 'Semgrep `p/python`', 'p/python', undefined),
  'operator-supplied': {
    id: 'operator-supplied',
    label: 'Operator-supplied rules',
    origin: 'operator',
    locator: '',
    licence: OPERATOR,
    bundled: false,
    optIn: false,
    offline: 'available',
  },
};

/**
 * The directory a bundled pack lives in, resolved from this module.
 *
 * `src/scanners/` and `dist/scanners/` sit one level under the package root, so
 * the same relative walk finds the rules in a checkout and in an install.
 */
export function firstPartyPackDir(locator: string): string {
  return fileURLToPath(new URL(`../../${locator}`, import.meta.url));
}

/** The directory the first-party rules live in. */
export function firstPartyRulesDir(): string {
  return firstPartyPackDir(FIRST_PARTY_LOCATOR);
}

/** The source a finding from a first-party rule records. */
export const FIRST_PARTY_SOURCE_ID = 'arniko-core';

/**
 * What an install with no network runs when the operator named nothing.
 *
 * All three of our own packs. A rule only fires on the language it declares, so
 * the Python web pack costs a Java scan a second engine invocation and no
 * findings, and the Java web pack costs a Python scan the same; leaving either
 * out would mean an application scanned by the default install gets the
 * injection rules and nothing about XPath, LDAP, redirects, the session it
 * stores, the JWT it never verifies, or the XML parser it left open.
 */
export const DEFAULT_RULE_SOURCES = [FIRST_PARTY_SOURCE_ID, PYTHON_WEB_SOURCE_ID, JAVA_WEB_SOURCE_ID] as const;

/** One rule file's own id and version, as its header declares them. */
export interface RulePackCitation {
  /** The pack id the file declares, such as `arniko-core-java`. */
  id: string;
  version: string;
  /** The rule-source registry id this pack is reached through. */
  sourceId: string;
  /** The file inside the package. */
  file: string;
}

const PACK_ID_HEADER = /^\s*#\s*pack:\s*(\S+)\s*$/m;
const PACK_VERSION_HEADER = /^\s*#\s*version:\s*(\S+)\s*$/m;

/** Reads a pack file's `# pack:` and `# version:` lines, or null when either is absent. */
export function readPackHeaders(file: string): { id: string; version: string } | null {
  let text: string;
  try {
    text = readFileSync(file, 'utf8');
  } catch {
    return null;
  }
  const id = PACK_ID_HEADER.exec(text)?.[1];
  const version = PACK_VERSION_HEADER.exec(text)?.[1];
  return id && version ? { id, version } : null;
}

/**
 * The packs a run will apply, with the version each one declares.
 *
 * A scan that cannot name the pack it ran cannot be argued with, and the two
 * things a reviewer checks are the name and the version. A pack file with no
 * version header is reported as `unversioned` rather than left out: a rule set
 * nobody can cite is a finding nobody can trace, and silence would hide it.
 */
export function rulePackCitations(plan: RulePlan): RulePackCitation[] {
  const citations: RulePackCitation[] = [];
  for (const { source, locator } of plan.used) {
    let files: string[] = [];
    try {
      files = statSync(locator).isDirectory()
        ? readdirSync(locator)
            .filter((name) => name.endsWith('.yml') || name.endsWith('.yaml'))
            .sort()
            .map((name) => `${locator}/${name}`)
        : [locator];
    } catch {
      continue;
    }
    for (const file of files) {
      const headers = readPackHeaders(file);
      citations.push({
        id: headers?.id ?? `${source.id}:${file.split('/').pop() ?? file}`,
        version: headers?.version ?? 'unversioned',
        sourceId: source.id,
        file: file.split('/').slice(-1)[0] ?? file,
      });
    }
  }
  return citations;
}

const REGISTRY_REFERENCE = /^(auto|p|r|s)\//i;

/** A reference the engine resolves from the registry rather than from disk. */
export function isRegistryReference(reference: string): boolean {
  return REGISTRY_REFERENCE.test(reference) || reference === 'auto';
}

/** One rule source that will run, with the locator the engine is given. */
export interface PlannedRuleSource {
  source: RuleSource;
  locator: string;
}

export interface RulePlan {
  /** The sources that will run, in the order they were asked for. */
  used: PlannedRuleSource[];
  /** Sources that were asked for and will not run, and the reason a reader gets. */
  excluded: Array<{ id: string; reason: string }>;
  /**
   * True when the operator named nothing and this is the default set.
   *
   * The one thing the adapter does differently for it: a pack written for a
   * language the target does not hold is left out, because nobody asked for it
   * and an invocation it cannot use is a cost with no reading behind it. A
   * source an operator named runs whatever the target holds.
   */
  fromDefault: boolean;
}

export interface RuleSelection {
  rules?: string[];
  configPath?: string;
}

/** Splits a comma list, dropping blanks. */
function splitList(raw: string | undefined): string[] {
  return (raw ?? '')
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

/**
 * Resolves what was asked for into the registry entry it names.
 *
 * A source is named either by its id (`semgrep-secrets`) or by the reference an
 * operator would otherwise pass to the engine (`p/secrets`); everything else is
 * a path on disk and belongs to the operator.
 */
function sourceFor(reference: string): RuleSource | undefined {
  const byId = RULE_SOURCES[reference];
  if (byId) return byId;
  return Object.values(RULE_SOURCES).find((source) => source.locator === reference);
}

function operatorSource(locator: string): PlannedRuleSource {
  return { source: { ...RULE_SOURCES['operator-supplied']!, locator }, locator };
}

/**
 * The sources one run will use.
 *
 * The order is the one an operator expects: an explicit `configPath`, then the
 * configured list, then `ARNIKO_RULES_SOURCES`, then `OPENGREP_RULES`, then the
 * first-party pack. Nothing here reaches the network unless the operator named
 * a registry source and accepted its terms.
 */
export function planRuleSources(
  selection: RuleSelection = {},
  env: NodeJS.ProcessEnv = process.env,
  deployment: Deployment = deploymentFrom(env)
): RulePlan {
  if (selection.configPath) {
    return { used: [operatorSource(selection.configPath)], excluded: [], fromDefault: false };
  }

  const requested =
    selection.rules && selection.rules.length > 0
      ? selection.rules
      : splitList(env[RULE_SOURCES_ENV]).length > 0
        ? splitList(env[RULE_SOURCES_ENV])
        : splitList(env['OPENGREP_RULES']);

  const excluded: RulePlan['excluded'] = [];
  const used: PlannedRuleSource[] = [];
  const accepted = new Set(splitList(env[RULE_TERMS_ENV]).map((entry) => entry.toLowerCase()));

  for (const reference of requested.length > 0 ? requested : DEFAULT_RULE_SOURCES) {
    if (isRegistryReference(reference) && !sourceFor(reference)) {
      excluded.push({
        id: reference,
        reason: `${reference} is a registry rule reference Arniko has no licence position for. Registry rule sets are named in the rule-source registry (${Object.keys(RULE_SOURCES).join(', ')}), and one that is not there is not run.`,
      });
      continue;
    }

    const source = sourceFor(reference);
    if (!source) {
      // A path: the operator's own rules, under the operator's own terms.
      used.push(operatorSource(reference));
      continue;
    }

    if (source.origin === 'first-party' || source.origin === 'operator') {
      used.push({ source, locator: source.origin === 'first-party' ? firstPartyPackDir(source.locator) : source.locator });
      continue;
    }

    // Everything below is an upstream set: opt-in, accepted, and gated on the
    // deployment the same way a scanner is.
    if (!accepted.has(source.id.toLowerCase()) && !accepted.has('all')) {
      excluded.push({
        id: source.id,
        reason: `${source.label} is licensed under ${source.licence.spdx}; it does not run until the operator accepts those terms with ${RULE_TERMS_ENV}=${source.id}. The first-party pack (${FIRST_PARTY_SOURCE_ID}) covers the same classes offline.`,
      });
      continue;
    }

    const blocked = blockedReason(`rule source ${source.id}`, source.licence, deployment);
    if (blocked) {
      excluded.push({ id: source.id, reason: blocked });
      continue;
    }

    used.push({ source, locator: source.locator });
  }

  // A source named twice ran twice, which costs an engine invocation and makes
  // every finding it reports arrive twice under one id. Two operator paths are
  // two sources even though both are `operator-supplied`, so the locator is part
  // of what is deduplicated.
  const seen = new Set<string>();
  const unique = used.filter((planned) => {
    const key = `${planned.source.id}\u0000${planned.locator}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return { used: unique, excluded, fromDefault: requested.length === 0 };
}

/**
 * The source a rule id belongs to, for a finding that arrived without one.
 *
 * First-party rules are ours by namespace, so their source is known from the id
 * alone. Anything else could belong to any configured set, and is left to the
 * caller that ran it.
 */
export function isFirstPartyRule(ruleId: string | undefined): boolean {
  return (ruleId ?? '').startsWith(FIRST_PARTY_PREFIX);
}

/** What a finding records about the rule set that produced it. */
export function provenanceOf(planned: PlannedRuleSource): RuleProvenance {
  const { source, locator } = planned;
  return {
    id: source.id,
    origin: source.origin,
    licence: source.licence.spdx,
    redistributable: source.licence.redistributable,
    commercialUse: source.licence.commercialUse,
    ref: locator,
  };
}

/**
 * One pack a run applied, as a reader cites it: `arniko-core-python 1.2.0`.
 *
 * A finding records the *source* it came from (`arniko-core`), which is the
 * licence answer. It does not record which pack inside that source, and the
 * source in this repository holds three — a Java pack cannot say which version
 * of the Python rules produced the detection a fork is arguing about. A pack
 * declares its own id and version in its header for exactly this reason, so the
 * record is read from the file rather than inferred from its path.
 */
export interface RulePackRecord {
  id: string;
  version: string | null;
  /** The rule-source registry id the pack arrived through. */
  source: string;
  licence: string;
  redistributable: boolean;
  locator: string;
  /** Rule count the files declare. Null when the locator holds no file to count. */
  rules: number | null;
  digest: string | null;
}

/** A source that was asked for and did not run, and the reason a reader gets. */
export interface RuleSourceExclusion {
  id: string;
  reason: string;
}

/**
 * What a run's detection actually rested on, for the document and the output.
 *
 * `packs` is empty when no rule set ran (a dependency scanner reports a
 * package, not a rule), and never means unknown.
 */
export interface RuleUsage {
  packs: RulePackRecord[];
  excluded: RuleSourceExclusion[];
}

const PACK_HEADER = /^#\s*pack:\s*(\S+)\s*$/m;
const VERSION_HEADER = /^#\s*version:\s*(\S+)\s*$/m;
const RULE_ID_LINE = /^ {2}- id:\s*(\S+)\s*$/gm;

/**
 * Every YAML rule file under a locator, at any depth and in a stable order.
 *
 * The engine recurses, so this does too. A locator that is a directory of
 * packs — `rules/` holds `first-party/` and `python-web/` — is a supported
 * operator configuration through `OPENGREP_RULES`, and reading only its top
 * level recorded a run that loaded thirty rules as "operator-supplied
 * unversioned (0 rules)".
 */
export function ruleFiles(locator: string): string[] {
  if (!existsSync(locator)) return [];
  if (statSync(locator).isFile()) return [locator];
  return readdirSync(locator)
    .sort()
    .flatMap((entry) => {
      const child = path.join(locator, entry);
      if (statSync(child).isDirectory()) return ruleFiles(child);
      return /\.ya?ml$/.test(entry) ? [child] : [];
    });
}

/**
 * The rule ids a pack declares.
 *
 * Read from the file rather than from a run, so a pack that loaded nothing
 * reports the count it was asked for and the mismatch is visible.
 */
export function packRuleIds(file: string): string[] {
  const text = readFileSync(file, 'utf8');
  return [...text.matchAll(RULE_ID_LINE)].map((match) => match[1]!).filter((id) => id.length > 0);
}

/**
 * The packs a planned source puts into the run.
 *
 * A locator may hold several declared packs (`rules/first-party` holds three) or
 * none: a rule file an operator wrote carries no `# pack:` header, and a whole
 * rules checkout carries thousands. Those are recorded as one entry — the
 * operator's own rules or the registry set — with the rule count the files
 * declare and no version, because claiming a version nothing declared is worse
 * than saying there is none. Every file is read, so the count is the count the
 * engine was given and not the count of one directory level.
 */
function packsOf(planned: PlannedRuleSource): RulePackRecord[] {
  const { source, locator } = planned;
  const files = ruleFiles(locator);
  const declared = files
    .map((file) => ({ file, text: readFileSync(file, 'utf8') }))
    .map(({ file, text }) => ({ file, text, header: text.match(PACK_HEADER)?.[1] }))
    .filter((entry): entry is { file: string; text: string; header: string } => typeof entry.header === 'string');

  const packs: RulePackRecord[] = declared.map(({ file, text, header }) => ({
    id: header,
    version: text.match(VERSION_HEADER)?.[1] ?? null,
    source: source.id,
    licence: source.licence.spdx,
    redistributable: source.licence.redistributable,
    locator: file,
    rules: packRuleIds(file).length as number | null,
    digest: `sha256:${createHash('sha256').update(text).digest('hex')}`,
  }));

  // Rules the operator wrote sit beside declared packs and are still rules the
  // engine applied: a directory holding one pack and one hand-written file is
  // two facts, and recording only the first hides six rules.
  const undeclared = files.filter((file) => !declared.some((entry) => entry.file === file));
  if (undeclared.length > 0) {
    packs.push({
      id: source.id,
      version: null,
      source: source.id,
      licence: source.licence.spdx,
      redistributable: source.licence.redistributable,
      locator,
      rules: undeclared.reduce((total, file) => total + packRuleIds(file).length, 0),
      digest: null,
    });
  }

  // A locator the engine resolves itself — `p/secrets`, `r/python` — holds no
  // file on this machine, so its rule count is unknown. Null says that; zero
  // would say it applied no rules, which is the opposite.
  if (packs.length === 0) {
    packs.push({
      id: source.id,
      version: null,
      source: source.id,
      licence: source.licence.spdx,
      redistributable: source.licence.redistributable,
      locator,
      rules: isRegistryReference(locator) ? null : 0,
      digest: null,
    });
  }

  return packs;
}

/**
 * What a run used, for the document and for the one line the CLI prints.
 *
 * The point of both is the same: a number is only reproducible if the rule set
 * behind it is named with a version. A registration-only tool cannot reproduce
 * another's figure at all, which is why a benchmark that does not say this is a
 * claim about a configuration nobody can find again.
 */
export function describeRulePlan(plan: RulePlan): RuleUsage {
  return {
    packs: plan.used.flatMap(packsOf),
    excluded: plan.excluded.map(({ id, reason }) => ({ id, reason })),
  };
}

/** `arniko-core-python 1.2.0 (6 rules)`, the shape the output and docs share. */
export function packLabel(pack: RulePackRecord): string {
  const version = pack.version ?? 'unversioned';
  if (pack.rules === null) return `${pack.id} ${version} (rule count unknown)`;
  return `${pack.id} ${version} (${pack.rules} ${pack.rules === 1 ? 'rule' : 'rules'})`;
}
