/**
 * Every output format, in one table.
 *
 * A format is a projection of the contract document and nothing else, so this
 * module is the only place that knows the list, and the CLI asks it rather than
 * carrying a second copy. `--format <name>` is resolved here, and an unknown name
 * is an error instead of a silent fall back to the table: a pipeline that asked
 * for JUnit and got a table has been told something it cannot parse, which is the
 * quiet version of the failure this product exists to avoid.
 */

import { canonicalJsonPretty } from '../contract/canonical.js';
import { coverageLine, renderTable } from '../contract/present.js';
import { sarifFromContract } from '../contract/sarif.js';
import type { ContractDocument } from '../contract/types.js';
import { githubFromContract } from './annotations.js';
import { checkstyleFromContract } from './checkstyle.js';
import { CSV_COLUMNS, csvFromContract } from './csv.js';
import { emacsFromContract, vimFromContract } from './editors.js';
import { gitlabJson } from './gitlab.js';
import { gitlabSastJson, gitlabSecretsJson } from './gitlabReports.js';
import { junitFromContract } from './junit.js';
import { textFromContract } from './text.js';

export type OutputFormat =
  | 'table'
  | 'json'
  | 'sarif'
  | 'text'
  | 'junit'
  | 'gitlab'
  | 'gitlab-sast'
  | 'gitlab-secrets'
  | 'github'
  | 'checkstyle'
  | 'csv'
  | 'emacs'
  | 'vim';

export interface FormatDefinition {
  /** What a reader gets, in one sentence, for `--help`. */
  description: string;
  /** Other names the pipeline in front of us uses for the same thing. */
  aliases: readonly string[];
  mediaType: string;
  /**
   * Whether stdout is a document a machine parses. A machine format sends the
   * run's prose to stderr so a redirect captures a clean document.
   */
  machineReadable: boolean;
  /** The schema the output is validated against in tests, when one exists. */
  schema: string | null;
}

export const FORMATS: Record<OutputFormat, FormatDefinition> = {
  table: {
    description: 'a fixed-width table for a terminal',
    aliases: [],
    mediaType: 'text/plain',
    machineReadable: false,
    schema: null,
  },
  text: {
    description: 'a plain-text report: every finding, its path and its fix',
    aliases: ['human'],
    mediaType: 'text/plain',
    machineReadable: false,
    schema: null,
  },
  json: {
    description: 'the contract document, canonical and indented',
    aliases: ['arniko'],
    mediaType: 'application/json',
    machineReadable: true,
    schema: 'schema/findings-2.schema.json',
  },
  sarif: {
    description: 'SARIF 2.1.0 for code scanning and IDE readers',
    aliases: ['sarif2'],
    mediaType: 'application/sarif+json',
    machineReadable: true,
    schema: 'schema/external/sarif-2.1.0.schema.json',
  },
  junit: {
    description: 'JUnit XML: findings as failing tests, exclusions as skipped ones',
    aliases: ['junit-xml', 'xml'],
    mediaType: 'application/xml',
    machineReadable: true,
    schema: 'schema/external/junit.xsd',
  },
  gitlab: {
    description: 'GitLab Code Quality JSON for the merge-request widget',
    aliases: ['gitlab-code-quality', 'codequality', 'gitlab-codequality'],
    mediaType: 'application/json',
    machineReadable: true,
    schema: null,
  },
  'gitlab-sast': {
    description: 'GitLab SAST report JSON for the Security Dashboard',
    aliases: ['gitlab-sast-report'],
    mediaType: 'application/json',
    machineReadable: true,
    schema: 'schema/external/gitlab-sast-report-format-15.2.5.schema.json',
  },
  'gitlab-secrets': {
    description: 'GitLab Secret Detection report JSON for the Security Dashboard',
    aliases: ['gitlab-secret-detection', 'gitlab-secrets-report'],
    mediaType: 'application/json',
    machineReadable: true,
    schema: 'schema/external/gitlab-secret-detection-report-format-15.2.5.schema.json',
  },
  github: {
    description: 'GitHub workflow annotation lines for a pull request',
    aliases: ['github-annotations', 'gh-annotations', 'annotations'],
    mediaType: 'text/plain',
    machineReadable: true,
    schema: null,
  },
  checkstyle: {
    description: 'Checkstyle XML for Jenkins and SonarQube',
    aliases: ['checkstyle-xml'],
    mediaType: 'application/xml',
    machineReadable: true,
    schema: null,
  },
  csv: {
    description: `CSV with ${CSV_COLUMNS.length} columns, exclusions included`,
    aliases: [],
    mediaType: 'text/csv',
    machineReadable: true,
    schema: null,
  },
  emacs: {
    description: 'Emacs single-line format: path:line:col:severity(rule):line text:message',
    aliases: ['emacs-single-line'],
    mediaType: 'text/plain',
    machineReadable: true,
    schema: null,
  },
  vim: {
    description: 'Vim single-line format: path:line:col:severity:rule:message',
    aliases: ['vim-single-line'],
    mediaType: 'text/plain',
    machineReadable: true,
    schema: null,
  },
};

/** Every name a caller may pass to `--format`, in the order `--help` prints them. */
export const FORMAT_NAMES = Object.keys(FORMATS) as OutputFormat[];

/** The canonical format for a name or alias, or null when nothing matches. */
export function resolveFormat(name: string): OutputFormat | null {
  const wanted = name.trim().toLowerCase();
  for (const format of FORMAT_NAMES) {
    if (format === wanted) return format;
    if (FORMATS[format].aliases.includes(wanted)) return format;
  }
  return null;
}

/** Every accepted spelling, for an error message that tells a user what to type. */
export function formatNamesInUse(): string {
  return FORMAT_NAMES.join(', ');
}

export interface RenderOptions {
  /** The engine version the CLI knows, so a stand-alone projection names the same build. */
  toolVersion?: string;
  /**
   * The commit the scan read. The GitLab secret detection report requires a
   * commit sha on every location; when this is absent the report carries the
   * documented placeholder rather than a commit nobody read.
   */
  commitSha?: string | null;
}

export interface RenderedReport {
  format: OutputFormat;
  body: string;
  mediaType: string;
  machineReadable: boolean;
}

/** Renders one document in one format. The body never ends without a newline. */
export function renderReport(
  document: ContractDocument,
  format: OutputFormat,
  options: RenderOptions = {},
): RenderedReport {
  const body = ((): string => {
    switch (format) {
      case 'json':
        return canonicalJsonPretty(document);
      case 'sarif':
        return JSON.stringify(
          sarifFromContract(document, { driverName: 'arniko', toolVersion: options.toolVersion ?? document.engine.version }),
          null,
          2,
        );
      case 'junit':
        return junitFromContract(document, options);
      case 'gitlab':
        return gitlabJson(document);
      case 'gitlab-sast':
        return gitlabSastJson(document, options);
      case 'gitlab-secrets':
        return gitlabSecretsJson(document, options);
      case 'github':
        return githubFromContract(document, coverageLine(document));
      case 'checkstyle':
        return checkstyleFromContract(document);
      case 'csv':
        return csvFromContract(document);
      case 'emacs':
        return emacsFromContract(document);
      case 'vim':
        return vimFromContract(document);
      case 'text':
        return textFromContract(document, options);
      case 'table':
        return renderTable(document);
    }
  })();

  return {
    format,
    body: body.endsWith('\n') ? body : `${body}\n`,
    mediaType: FORMATS[format].mediaType,
    machineReadable: FORMATS[format].machineReadable,
  };
}
