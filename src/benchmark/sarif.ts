/**
 * SARIF, so the suite's own scorer can grade us.
 *
 * This is the comparability story in one file: `--format sarif` writes the run in
 * the format OWASP's `BenchmarkUtils` reads, so the comparable number comes from
 * the suite's arithmetic and not from ours. If our scorer and theirs disagree by
 * one case, ours is the bug.
 *
 * Two choices in the projection matter to a reader:
 *
 * - **The CWE goes in the rule's `tags`, in `CWE-<n>: <name>` form**, which is
 *   what `SarifReader` parses and what every Semgrep-shaped SARIF carries.
 * - **Paths are relative to the suite root with forward slashes**, because the
 *   reader resolves them against the tree it knows, and an absolute path from
 *   our scratch directory names a place that will not exist tomorrow.
 */

import type { ScoredFinding } from './types.js';
import type { SuiteResult } from './suiteRun.js';

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: SarifRun[];
}

interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  properties: { tags: string[]; precision: string };
}

interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>;
  properties: { state: string; cwe: string | null };
}

interface SarifRun {
  tool: { driver: { name: string; version: string; informationUri: string; rules: SarifRule[] } };
  results: SarifResult[];
  properties: Record<string, unknown>;
}

const CWE_NAMES: Record<string, string> = {
  '22': 'Path Traversal',
  '78': 'OS Command Injection',
  '79': 'Cross-site Scripting',
  '89': 'SQL Injection',
  '90': 'LDAP Injection',
  '94': 'Code Injection',
  '95': 'Eval Injection',
  '327': 'Broken or Risky Cryptographic Algorithm',
  '328': 'Use of Weak Hash',
  '330': 'Use of Insufficiently Random Values',
  '501': 'Trust Boundary Violation',
  '502': 'Deserialization of Untrusted Data',
  '611': 'XML External Entity',
  '614': 'Sensitive Cookie Without Secure Attribute',
  '643': 'XPath Injection',
  '918': 'Server-Side Request Forgery',
};

/** `CWE-89: SQL Injection`, the tag shape `SarifReader` looks for. */
function cweTag(cwe: string | null): string | null {
  if (!cwe) return null;
  const number = /(\d+)/.exec(cwe)?.[1];
  if (!number) return null;
  const name = CWE_NAMES[number];
  return name ? `CWE-${number}: ${name}` : `CWE-${number}`;
}

function severityOf(state: string): SarifResult['level'] {
  if (state === 'exploitable' || state === 'reachable') return 'error';
  if (state === 'present') return 'warning';
  return 'note';
}

/**
 * The SARIF projection of a run.
 *
 * Rule ids are the ones the scanners reported and survive into SARIF unchanged:
 * a reader who wants to know which rule fired can, and the suite's scorer keys
 * its own categories off the CWE tag rather than off our naming.
 */
export function toSarif(result: SuiteResult): SarifLog {
  const rules: SarifRule[] = [];
  const ruleIndex = new Map<string, number>();
  const results: SarifResult[] = [];

  const findings: ScoredFinding[] = [...result.findings].sort(
    (a, b) =>
      (a.file ?? '').localeCompare(b.file ?? '') ||
      (a.line ?? 0) - (b.line ?? 0) ||
      (a.rule ?? '').localeCompare(b.rule ?? '') ||
      a.scanner.localeCompare(b.scanner),
  );

  for (const finding of findings) {
    if (finding.file === null) continue;
    const ruleId = finding.rule ?? `${finding.scanner}-unnamed`;
    const tag = cweTag(finding.cwe ?? null);
    let index = ruleIndex.get(ruleId);
    if (index === undefined) {
      index = rules.length;
      ruleIndex.set(ruleId, index);
      rules.push({
        id: ruleId,
        name: ruleId.replace(/[^A-Za-z0-9]+/g, '_'),
        shortDescription: { text: `Reported by ${finding.scanner}` },
        properties: {
          // `SarifReader` takes the first tag off each rule; the rest are kept
          // for a reader that wants them.
          tags: tag ? [tag, `security`, `scanner:${finding.scanner}`] : [`security`, `scanner:${finding.scanner}`],
          precision: 'medium',
        },
      });
    }
    results.push({
      ruleId,
      ruleIndex: index,
      level: severityOf(finding.state),
      message: { text: `${finding.rule ?? 'finding'} reported by ${finding.scanner} (${finding.state})` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.file },
            region: { startLine: Math.max(1, finding.line ?? 1) },
          },
        },
      ],
      properties: { state: finding.state, cwe: finding.cwe ?? null },
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'arniko',
            version: result.engine.version,
            informationUri: 'https://dirgha.ai/arniko',
            rules,
          },
        },
        results,
        properties: {
          suite: result.suite.id,
          suiteVersion: result.suite.version,
          suiteDigest: result.suite.digest,
          matching: result.matching,
          configuration: { scanners: result.configuration.scanners, graph: result.configuration.graph },
        },
      },
    ],
  };
}
