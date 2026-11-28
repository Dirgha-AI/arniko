/**
 * What a finding rests on, as text a person can read in an editor.
 *
 * The diagnostic says what was found. This says what stands behind it: the
 * state's required support, the recorded path, the proof record when one was
 * run, the scanner that reported it, and the coverage denominators of the run
 * that produced it. It is the same evidence the CLI prints, built from the same
 * helpers in `src/contract/present.ts` rather than by a second set of sentences.
 *
 * The last section is the part an editor needs most. A gutter icon implies that
 * Arniko looked everywhere and this is what it found. It did not: it read what
 * the run analysed. Here that limit is written down next to the finding it
 * limits, instead of in documentation the person reading the icon will not open.
 */

import { assertPresentable, coverageLine, renderPath, verdictSentence } from '../contract/present.js';
import type { ContractDocument, ContractFinding, FindingState } from '../contract/types.js';
import { echoedValues, type ProofNote } from './diagnostics.js';

export interface EvidenceOptions {
  /** A proof attempt made from the editor, when one was made. */
  proof?: ProofNote | undefined;
  /** ISO 8601 of the analysis this evidence comes from. */
  analysedAt?: string | null;
}

/**
 * The limit that applies to this state, in one sentence.
 *
 * Written per state on purpose: "reachable" and "unreachable" are both claims
 * about a graph, and a person who reads one as a claim about the running program
 * has been misled by the icon rather than by the report.
 */
const STATE_LIMIT: Record<FindingState, string> = {
  exploitable:
    'A check ran against this code and its assertion arrived. The support line above names the record the scan read, and the proof line names the run made from here.',
  reachable:
    'The path comes from the graph Arniko built over the files it read. Nothing was executed to confirm it, and a hop marked as inferred is a proposal the graph then walked.',
  present:
    'A scanner reported this. Whether a route from an entry point reaches it was not determined, so this is presence and nothing more.',
  unreachable:
    'The graph found no path from an entry point, over the files the analysis read. A file it did not read could still hold one.',
  not_applicable: 'A rule excluded this finding. The rule is named above, and the exclusion is recorded in the scan document.',
  unknown: 'The code analysis could not answer this one. The reason is above, and it is the whole of what is known.',
};

/** The markdown a client shows when a person asks what is behind a finding. */
export function evidenceMarkdown(
  finding: ContractFinding,
  document: ContractDocument,
  options: EvidenceOptions = {},
): string {
  const state: FindingState = options.proof?.verdict === 'proven' ? 'exploitable' : finding.state;
  const lines: string[] = [];
  lines.push(`# ${finding.title}`);
  lines.push('');
  lines.push(verdictSentence(finding));
  lines.push('');
  lines.push(`- Scan state: ${finding.state}`);
  lines.push(`- Support: ${finding.stateSupport.kind} — ${finding.stateSupport.ref}`);
  lines.push(`- Scanner: ${finding.scanner}`);
  if (finding.rule) lines.push(`- Rule: ${finding.rule}`);
  if (finding.cwe) lines.push(`- CWE: ${finding.cwe}`);
  if (finding.owasp) lines.push(`- OWASP: ${finding.owasp}`);
  if (finding.ruleSource) {
    lines.push(`- Rule source: ${finding.ruleSource.id} (${finding.ruleSource.licence}, ${finding.ruleSource.origin})`);
  }
  lines.push(`- Path: ${renderPath(finding.path)}`);
  if (finding.suppression) {
    lines.push(
      `- Suppressed: ${finding.suppression.kind} by ${finding.suppression.source} — ${finding.suppression.reason}`,
    );
  }
  if (options.proof) {
    lines.push(
      `- Proof: ${options.proof.verdict} at ${options.proof.at} — ${options.proof.reason}. This record belongs to the analysis above, and the next analysis drops it.`,
    );
    const run = [options.proof.image ? `image ${options.proof.image}` : null, options.proof.assertion ? `assertion ${options.proof.assertion}` : null]
      .filter((part): part is string => part !== null)
      .join(', ');
    if (run.length > 0) lines.push(`- Proof run: ${run}`);
  }
  if (finding.excerpt) {
    lines.push('');
    lines.push('```');
    lines.push(finding.excerpt);
    lines.push('```');
  }
  if (finding.remediation) {
    lines.push('');
    lines.push(`Fix: ${finding.remediation}`);
  }
  lines.push('');
  lines.push('## What this does not tell you');
  lines.push('');
  lines.push(STATE_LIMIT[state]);
  if (options.analysedAt) lines.push(`Analysed at ${options.analysedAt}.`);
  lines.push(coverageLine(document));
  lines.push('A finding in a file the analysis did not read is not in this view, and the scan document names those files.');

  return assertPresentable(lines.join('\n'), { opaque: opaqueFor(finding, document, options) });
}

/** One line for a hover, which has room for one claim and one limit. */
export function evidenceSummary(
  finding: ContractFinding,
  document: ContractDocument,
  options: EvidenceOptions = {},
): string {
  const text = [verdictSentence(finding), `Support: ${finding.stateSupport.kind} — ${finding.stateSupport.ref}.`];
  if (finding.path) text.push(`Path: ${renderPath(finding.path, { collapse: true })}.`);
  if (options.proof?.verdict === 'proven') text.push(`Proof: proven at ${options.proof.at}.`);
  text.push(coverageLine(document));
  return assertPresentable(text.join('\n'), { opaque: opaqueFor(finding, document, options) });
}

/** Every value in the text that Arniko echoed from the scan rather than wrote. */
function opaqueFor(finding: ContractFinding, document: ContractDocument, options: EvidenceOptions): string[] {
  const values = echoedValues(document);
  values.push(finding.id);
  if (finding.excerpt) values.push(finding.excerpt);
  if (options.proof) {
    values.push(options.proof.reason);
    if (options.proof.image) values.push(options.proof.image);
    if (options.proof.assertion) values.push(options.proof.assertion);
  }
  return values;
}
