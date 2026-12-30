/**
 * How each scanner tool signals its three outcomes.
 *
 * A tool either found things, ran and found nothing, or broke — and the third is
 * the one that must never look like the second. `execution.ts` owns the rules that
 * keep them apart; this file is the data the rules read, one entry per CLI tool,
 * kept beside `licensing.ts` because both are facts about a tool rather than
 * choices an adapter makes.
 *
 * What belongs in an entry:
 *
 * - `ran` — the exit codes that carry a report. A gitleaks-family tool exits 1
 *   when it finds leaks and a semgrep-family tool exits 0 either way; naming the
 *   codes here is what stops each adapter guessing.
 * - `report` — `stdout`, or `file` for a tool that writes a report where it is
 *   told and prints nothing usable.
 * - `empty` — the tool's own document shape for "nothing found". Only this can
 *   call a run clean, and it throws when the document is some other shape, which
 *   is what makes a wrong-shaped report a parse failure rather than an empty list.
 * - `emptyStream` — the JSON-lines emitters write nothing at all when they find
 *   nothing. Only a declaration may say so; without it an empty stream is a
 *   failure, because a report that did not arrive is not a report of nothing.
 */

import type { ToolSignals } from './execution.js';

/** The tools whose report is a JSON-lines stream with no enclosing document. */
const jsonLines: ToolSignals<unknown> = {
  ran: [0],
  report: 'stdout',
  emptyStream: 'clean',
  empty: () => true,
};

/**
 * Keyed by tool id. Declared without the `Record<string, …>` annotation on
 * purpose: the annotation erases the keys, every lookup then returns
 * `ToolSignals | undefined`, and each adapter papered over that with `!` — a
 * compile-time promise hiding a runtime `TypeError` if a tool was ever missing.
 * A literal object makes `SIGNALS['bandit']` a value, and a typo a compile error.
 */
export const SIGNALS = {
  garak: jsonLines,

  // Exits 0 whether or not it found anything; `results` is its only statement.
  opengrep: {
    ran: [0],
    report: 'stdout',
    empty: (report) => reportArray(report, 'results').length === 0,
  },

  // Severity-grouped object, where `{}` is a scan that read the tree and found
  // nothing. The adapter's parser rejects anything that is not that shape.
  bearer: {
    ran: [0],
    report: 'stdout',
    empty: (report) => reportGroups(report).length === 0,
  },

  // Exit 183 is "found something"; clean writes no line at all.
  trufflehog: { ...jsonLines, ran: [0, 183] },

  // Always exits 0 on a completed scan. `Results` lists a row per artifact it
  // examined, so clean means every finding list in every row is empty.
  trivy: {
    ran: [0],
    report: 'stdout',
    empty: (report) =>
      reportArray(report, 'Results').every((row) => {
        const entry = (row ?? {}) as Record<string, unknown>;
        return ['Vulnerabilities', 'Misconfigurations', 'Secrets'].every(
          (key) => ((entry[key] as unknown[] | undefined) ?? []).length === 0
        );
      }),
  },

  // 1 means it found issues, which is success for us.
  bandit: {
    ran: [0, 1],
    report: 'stdout',
    empty: (report) => reportArray(report, 'results').length === 0,
  },

  // A database or query that fails makes the wrapper say failed; a SARIF run with
  // no results is a query suite that analysed code and found nothing. The
  // database step writes no report at all, which is why codeql's adapter passes
  // `report: 'none'` for that one command.
  codeql: {
    ran: [0],
    report: 'file',
    empty: (report) => {
      const runs = reportArray(report, 'runs');
      return runs.every((run) => {
        const results = (run as Record<string, unknown> | null)?.['results'];
        if (results === undefined || results === null) return true;
        if (!Array.isArray(results)) throw new Error('codeql SARIF run has no `results` array');
        return results.length === 0;
      });
    },
  },

  // Gitleaks family, invoked with `--exit-code 0` so the exit says nothing about
  // findings. The report file is the authority — and this tool writes none at all
  // when a tree is clean, which is its declared clean signal rather than a lost
  // report. A file that exists but does not parse is still a failure.
  betterleaks: {
    // `--exit-code 0` is passed, so a completed scan always exits 0 and any
    // non-zero code is an error the operator needs to see.
    ran: [0],
    report: 'file',
    emptyStream: 'clean',
    empty: (report) => reportEntries(report).length === 0,
  },

  // `--soft-fail` makes it exit 0 either way; 1 is accepted for installs that
  // drop the flag. Clean means no failed check in any framework block.
  checkov: {
    ran: [0, 1],
    report: 'stdout',
    empty: (report) => reportFrameworkBlocks(report).every((block) => failedChecks(block) === 0),
  },

  // Exits 50 when it reports results, which is the answer we asked for; 0 is a
  // run that found nothing (and what `--ignore-on-exit results` makes both).
  // Its JSON report is written into the output directory, never to stdout.
  kics: {
    ran: [0, 50],
    report: 'file',
    empty: (report) => {
      const queries = (report as { queries?: unknown } | null)?.queries;
      if (!Array.isArray(queries)) throw new Error('report has no `queries` array');
      return queries.length === 0;
    },
  },

  // Exits non-zero when `--fail-on` matches, and still writes the JSON report.
  grype: {
    ran: [0, 1],
    report: 'stdout',
    empty: (report) => reportArray(report, 'matches').length === 0,
  },

  promptfoo: {
    ran: [0],
    report: 'stdout',
    empty: (report) => reportArray(report, 'results').length === 0,
  },

  // Exits 1 when it reports vulnerabilities, which is the answer we asked for.
  snyk: {
    ran: [0, 1],
    report: 'stdout',
    empty: (report) => reportArray(report, 'vulnerabilities').length === 0,
  },

  // Writes its JSON report into the directory it is given, and exits 1 when it
  // flags a dependency.
  'owasp-dependency-check': {
    ran: [0, 1],
    report: 'file',
    empty: (report) => reportArray(report, 'dependencies').length === 0,
  },

  // Its progress output shares stdout with the report, so the adapter's parser
  // finds the document; an empty list of results is the clean signal.
  deepteam: {
    ran: [0],
    report: 'stdout',
    empty: (report) => reportEntries(report).length === 0,
  },
  // Exits 1 when it reports vulnerabilities, and writes `results` either way.
  'osv-scanner': {
    ran: [0, 1],
    report: 'stdout',
    empty: (report) => {
      const results = reportArray(report, 'results');
      return results.every((row) => {
        const packages = (row as Record<string, unknown> | null)?.['packages'];
        if (packages === undefined || packages === null) return true;
        if (!Array.isArray(packages)) throw new Error('osv result has no `packages` array');
        return packages.every((pkg) => {
          const vulnerabilities = (pkg as Record<string, unknown> | null)?.['vulnerabilities'];
          if (vulnerabilities === undefined || vulnerabilities === null) return true;
          if (!Array.isArray(vulnerabilities)) throw new Error('osv package has no `vulnerabilities` array');
          return vulnerabilities.length === 0;
        });
      });
    },
  },

  // An SBOM is the report, so a document with no components describes a tree
  // with nothing in it. The adapter always asks for CycloneDX JSON.
  syft: {
    ran: [0],
    report: 'stdout',
    empty: (report) => {
      const document = report as Record<string, unknown> | null;
      if (document?.['bomFormat'] !== 'CycloneDX') throw new Error('syft report is not a CycloneDX document');
      return reportArray(report, 'components').length === 0;
    },
  },

  // Exits 1 when it finds issues, and writes `Issues: null` rather than `[]` on
  // a tree with none. The field is required: a document without it is not its
  // report.
  gosec: {
    ran: [0, 1],
    report: 'stdout',
    empty: (report) => {
      const document = report as Record<string, unknown> | null;
      if (!document || typeof document !== 'object' || !('Issues' in document)) {
        throw new Error('gosec report has no `Issues` field');
      }
      const issues = document['Issues'];
      if (issues === null || issues === undefined) return true;
      if (!Array.isArray(issues)) throw new Error('gosec `Issues` is not an array');
      return issues.length === 0;
    },
  },

  // 0 clean, 1 issues found, 3 the max-issues threshold reached. 2 is a
  // configuration error and stays out, so a run that analysed nothing cannot
  // read as a clean one.
  detekt: {
    ran: [0, 1, 3],
    report: 'file',
    empty: (report) => {
      const runs = reportArray(report, 'runs');
      return runs.every((run) => {
        const results = (run as Record<string, unknown> | null)?.['results'];
        if (results === undefined) return true;
        if (!Array.isArray(results)) throw new Error('detekt SARIF run has no `results` array');
        return results.length === 0;
      });
    },
  },

  // The XML report is parsed to BugInstance records; none is a clean run.
  spotbugs: {
    ran: [0],
    report: 'file',
    empty: (report) => {
      if (!Array.isArray(report)) throw new Error('spotbugs report did not parse to BugInstance records');
      return report.length === 0;
    },
  },

  // A check scored below 10 is one the repository does not pass; -1 is "not
  // measured" and is reported as such rather than dropped.
  scorecard: {
    ran: [0],
    report: 'stdout',
    empty: (report) => {
      const checks = reportArray(report, 'checks');
      return checks.every((check) => {
        const score = (check as Record<string, unknown> | null)?.['score'];
        return typeof score === 'number' && score >= 10;
      });
    },
  },

} satisfies Record<string, ToolSignals<unknown>>;

/**
 * Small shape readers the declarations use. Each throws when the document is not
 * the shape that tool's report has, which is what turns "the tool wrote something
 * else" into a parse failure instead of an empty findings list.
 */
function reportArray(report: unknown, key: string): unknown[] {
  const value = (report as Record<string, unknown> | null)?.[key];
  if (!Array.isArray(value)) {
    throw new Error(`report has no \`${key}\` array`);
  }
  return value;
}

function reportEntries(report: unknown): unknown[] {
  if (!Array.isArray(report)) throw new Error('report is not an array of findings');
  return report;
}

function reportGroups(report: unknown): unknown[] {
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    throw new Error('report is not an object of severity groups');
  }
  return Object.values(report as Record<string, unknown>).flatMap((group) =>
    Array.isArray(group) ? group : []
  );
}

function reportFrameworkBlocks(report: unknown): unknown[] {
  if (Array.isArray(report)) {
    if (report.length === 0) throw new Error('report is an empty list, not a checkov document');
    return report;
  }
  if (report && typeof report === 'object') return [report];
  throw new Error('report is not a checkov document or a list of them');
}

/** Checkov nests its checks under `results`; older builds put them at the top. */
function failedChecks(block: unknown): number {
  const entry = (block ?? {}) as Record<string, unknown>;
  const results = (entry['results'] ?? entry) as Record<string, unknown>;
  const failed = results['failed_checks'];
  if (!Array.isArray(failed)) throw new Error('checkov block has no `failed_checks` array');
  return failed.length;
}
