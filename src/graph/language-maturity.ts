/**
 * Language maturity model (SEM-LANG-046).
 *
 * A language's maturity is a declared, tested capability set: lifecycle kind,
 * the capabilities its corpus proves, and what it does not claim. A language
 * with no record is `undeclared` with a reason.
 */

import {
  IDENTITY_BOUNDARY,
  LANGUAGE_IDENTITIES,
  languageIdentity,
  type LanguageIdentity,
  type LanguageReader,
} from './language-identity.js';

export type MaturityState = 'declared' | 'undeclared';

/** What a declared language proves, one flag per graph capability. */
export interface LanguageCapabilities {
  parse: boolean;
  functions: boolean;
  classes: boolean;
  calls: boolean;
  imports: boolean;
  entries: boolean;
  sinks: boolean;
  sources: boolean;
  taint: boolean;
  crossFile: boolean;
}

export interface LanguageMaturity {
  id: string;
  state: 'declared';
  lifecycle: LanguageReader;
  capabilities: LanguageCapabilities;
  limits: readonly string[];
  conformance: readonly string[];
}

/** The explicit reason an undeclared identity carries instead of a capability claim. */
export const UNDECLARED_REASON = 'no conformance corpus is recorded for this language; no capability is claimed';

const NO_CAPABILITIES: LanguageCapabilities = {
  parse: false,
  functions: false,
  classes: false,
  calls: false,
  imports: false,
  entries: false,
  sinks: false,
  sources: false,
  taint: false,
  crossFile: false,
};

/**
 * Declared maturity records, keyed by identity id.
 *
 * A record lands in the same change as the conformance corpus that proves it.
 * The corpus must exercise the grammar and source and span identity, and the
 * explicit unsupported or unresolved states the declaration relies on.
 */
export const LANGUAGE_MATURITY: Readonly<Record<string, LanguageMaturity>> = {
  bash: {
    id: 'bash',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      calls: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
    },
    limits: [
      'A shell script is modelled as commands and functions; it has no classes and no import records.',
      'A command word that is an expansion stays an open call site; it never supports an absence claim.',
      'Calls into a sourced file are not bound across files by this corpus.',
    ],
    conformance: ['tests/graph/bash.test.ts'],
  },
  lua: {
    id: 'lua',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'Lua tables are not classes; a function named through a table is a qualified function name.',
      'A computed table key stays an open call site rather than a guessed function.',
      'A required module binds a call to the function it names; other module loading stays unresolved.',
    ],
    conformance: ['tests/graph/lua.test.ts'],
  },
  json: {
    id: 'json',
    state: 'declared',
    lifecycle: 'data',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
    },
    limits: [
      'A JSON document is validated data, not a program; it contributes no function, call, entry or sink.',
      'A document the grammar rejects is a parse failure, never an empty and apparently clean file.',
    ],
    conformance: ['tests/graph/parse/json.test.ts'],
  },
  xml: {
    id: 'xml',
    state: 'declared',
    lifecycle: 'data',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
    },
    limits: [
      'An XML document is validated data, not a program; it contributes no function, call, entry or sink.',
      'A document the grammar rejects is a parse failure, never an empty and apparently clean file.',
      'Only `.xml` is mapped; `.xsd`, `.xsl` and `.svg` stay outside the modelled set.',
    ],
    conformance: ['tests/graph/parse/xml.test.ts'],
  },
  yaml: {
    id: 'yaml',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      entries: true,
      sinks: true,
    },
    limits: [
      'A YAML document is a module and, when it holds a command key, a script entry; it declares no call, import or class.',
      'A command sink reached from the document entry is `reachable`, never `exploitable`; an anchor and alias is a value flow, not taint, and generated lockfiles stay outside the modelled set.',
    ],
    conformance: ['tests/graph/parse/yaml.test.ts'],
  },
  html: {
    id: 'html',
    state: 'declared',
    lifecycle: 'data',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
    },
    limits: [
      'An HTML document is validated markup, not a program; it contributes no function, call, entry or sink.',
      'A document the grammar rejects is a parse failure, never an empty and apparently clean file; `.xhtml` stays outside the modelled set.',
    ],
    conformance: ['tests/graph/parse/html.test.ts'],
  },
  clojure: {
    id: 'clojure',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A Clojure namespace is not a class; `defn` defines a function and `-main` is the CLI entry.',
      'A `:require` alias expands for sink matching, a `:refer` red helper binds across files, and `.edn` data is not mapped.',
      'A call through a value stays open: the sink is `not_analysed`, never unreachable; a literal shell call is reachable, never exploitable.',
    ],
    conformance: ['tests/graph/clojure.test.ts'],
  },
  solidity: {
    id: 'solidity',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
    },
    limits: [
      'A contract, interface or library is a class; a public or external function is an entry whose arguments are caller input.',
      'Calls across files are not claimed by this corpus; named imports record their alias.',
      'A literal sink argument is reachable, never exploitable.',
    ],
    conformance: ['tests/graph/parse/solidity.test.ts'],
  },
};

/** One identity with its maturity state: declared record or explicit unknown. */
export interface LanguageStatus {
  identity: LanguageIdentity;
  maturity: LanguageMaturity | null;
  undeclaredReason: string | null;
}

export function languageStatus(idOrName: string): LanguageStatus | null {
  const identity = languageIdentity(idOrName);
  if (!identity) return null;
  const maturity = LANGUAGE_MATURITY[identity.id] ?? null;
  return {
    identity,
    maturity,
    undeclaredReason: maturity ? null : UNDECLARED_REASON,
  };
}

export function languageStatuses(): LanguageStatus[] {
  return LANGUAGE_IDENTITIES.map((identity) => {
    const maturity = LANGUAGE_MATURITY[identity.id] ?? null;
    return { identity, maturity, undeclaredReason: maturity ? null : UNDECLARED_REASON };
  });
}

/** One language as `arniko graph languages --json` prints it. */
export interface LanguageReportEntry extends LanguageIdentity {
  maturity: MaturityState;
  capabilities: LanguageCapabilities | null;
  limits: readonly string[] | null;
  conformance: readonly string[] | null;
  undeclaredReason: string | null;
}

export interface LanguageReport {
  version: 1;
  boundary: string;
  languages: LanguageReportEntry[];
}

function reportEntry(status: LanguageStatus): LanguageReportEntry {
  return {
    ...status.identity,
    maturity: status.maturity ? 'declared' : 'undeclared',
    capabilities: status.maturity ? status.maturity.capabilities : null,
    limits: status.maturity ? status.maturity.limits : null,
    conformance: status.maturity ? status.maturity.conformance : null,
    undeclaredReason: status.undeclaredReason,
  };
}

/** The full identity and maturity report, deterministic and versioned. */
export function languageReport(): LanguageReport {
  return {
    version: 1,
    boundary: IDENTITY_BOUNDARY,
    languages: languageStatuses().map(reportEntry),
  };
}

export function languageReportEntry(idOrName: string): LanguageReportEntry | null {
  const status = languageStatus(idOrName);
  return status ? reportEntry(status) : null;
}
