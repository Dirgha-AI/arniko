/**
 * The two-page Executive 360 dossier, rendered strictly from the envelope and
 * its framework projections. No clock, no random id and no extra input: two
 * renders of one envelope are byte-identical.
 */
import { EVIDENCE_DISCLAIMER, type EvidenceEnvelope } from './evidence.js';
import { projectFrameworks, type FrameworkProjection, type ProjectionStatus } from './projections.js';
const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4, unknown: 5 };
const OPEN = new Set(['exploitable', 'reachable', 'present']);
const STAGE: Record<string, string> = { critical: 'now', high: 'now', medium: 'next', low: 'later', info: 'later', unknown: 'later' };
function countBy<T extends string>(values: readonly T[], keys: readonly T[]): Record<T, number> {
  const counts = Object.fromEntries(keys.map((key) => [key, 0])) as Record<T, number>;
  for (const value of values) if (value in counts) counts[value] += 1;
  return counts;
}
function summaryLine(summary: Record<ProjectionStatus, number>): string {
  return Object.entries(summary).filter(([, n]) => n > 0).map(([status, n]) => `${status} ${n}`).join(', ') || 'no controls';
}
function cell(text: string | null | undefined): string {
  return (text ?? '—').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}
export function renderExecutive360(envelope: EvidenceEnvelope, projections: readonly FrameworkProjection[] = projectFrameworks(envelope)): string {
  const admin = envelope.report_administration;
  const integrity = envelope.document_integrity;
  const findings = envelope.findings_control_observations.findings;
  const open = findings.filter((finding) => OPEN.has(finding.status));
  const states = countBy(findings.map((f) => f.status), ['exploitable', 'reachable', 'present', 'unreachable', 'not_applicable', 'unknown'] as const);
  const severities = countBy(findings.map((f) => f.severity), ['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const);
  const decisions = countBy(findings.map((f) => f.enforcement_decision), ['allow', 'deny', 'warn', 'error', 'undecided', 'conflict', 'not_evaluated'] as const);
  const unknownPolicy = findings.filter((finding) => finding.policy_input_status !== 'complete').length;
  const coverage = envelope.framework_assessment_configuration.coverage;
  const control = envelope.framework_assessment_configuration.control_status;
  const gaps = [...envelope.framework_assessment_configuration.evidence_gaps, ...envelope.appendices.declared_gaps].filter((gap) => gap.declared);
  const queue = [...open].sort((a, b) =>
    (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9)
    || (a.due_at ?? '9999').localeCompare(b.due_at ?? '9999')
    || a.finding_id.localeCompare(b.finding_id));
  const shown = queue.slice(0, 10);
  const slsa = envelope.appendices.slsa_verification;
  const lines: string[] = [
    `# Executive 360 Dossier — ${admin.title}`,
    '',
    `Report \`${integrity.report_id}\` · issued ${integrity.issued_at_utc} · classification ${admin.classification} · marker ${admin.report_marker}`,
    '',
    '<!-- page 1 -->',
    '',
    '## Operational Risk Snapshot',
    '',
    `- Findings: ${findings.length} total; ${open.length} open; by state: ${Object.entries(states).map(([key, n]) => `${key} ${n}`).join(', ')}.`,
    `- Severity: ${Object.entries(severities).map(([key, n]) => `${key} ${n}`).join(', ')}.`,
    `- Coverage: ${coverage.completed}/${coverage.requested} scanners completed, ${coverage.skipped} skipped, ${coverage.failed} failed; complete: ${coverage.complete ? 'yes' : 'no'}.`,
    `- Declared evidence gaps: ${gaps.length > 0 ? gaps.map((gap) => `${gap.kind} (${gap.reason})`).join('; ') : 'none'}.`,
    '',
    '## Policy Posture',
    '',
    `- Policy decisions: ${Object.entries(decisions).map(([key, n]) => `${key} ${n}`).join(', ')}.`,
    `- Unknown policy input: ${unknownPolicy} finding(s); an unknown input is error or undecided, never compliant.`,
    `- Control observations: passed ${control.passed}, failed ${control.failed}, warning ${control.warning}, skipped ${control.skipped}, error ${control.error}, not_tested ${control.not_tested}, not_applicable ${control.not_applicable}, undecided ${control.undecided}, none ${control.none}.`,
    ...projections.map((projection) => `- ${projection.framework}: ${summaryLine(projection.summary)}${projection.overlay ? ` (${projection.overlay})` : ''}.`),
    '',
    '<!-- page 2 -->',
    '',
    '## Staged Remediation Queue',
    '',
    '| Stage | Finding | Severity | State | Owner | Due | Remediation |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    ...shown.map((finding) => `| ${STAGE[finding.severity] ?? 'later'} | ${cell(finding.finding_id)} | ${finding.severity} | ${finding.status} | ${cell(finding.owner)} | ${cell(finding.due_at)} | ${cell(finding.remediation)} |`),
    '',
    queue.length > shown.length ? `And ${queue.length - shown.length} more open finding(s) in the envelope.` : 'No further open findings.',
    '',
    '## Cryptographic Audit Trail',
    '',
    `- Report id: \`${integrity.report_id}\`; supersedes: ${integrity.supersedes_report_id ?? 'none'}; revocation: ${integrity.revocation_status}.`,
    `- Canonical payload digest: \`${integrity.canonical_payload_digest}\`.`,
    `- Signature: ${integrity.signature ? 'present' : 'absent'}; signer: ${integrity.signer_id}; key: ${integrity.signing_key_id ?? 'not recorded'}; trusted timestamp: ${integrity.trusted_timestamp ?? 'not recorded'}.`,
    `- Identity: ${integrity.identity_id ?? 'placeholder'}; posture digest: ${integrity.posture_attestation_digest ?? 'placeholder'}; delegation links: ${integrity.avatar_delegation_chain.length}; binding: ${integrity.identity_binding_status}.`,
    `- Evidence rows: ${envelope.evidence_reproducibility.evidence.length}; offline validation: ${envelope.appendices.signature_validation_procedure}`,
    `- SLSA verification: verified ${slsa.verified ? 'yes' : 'no'}; errors ${slsa.errors.length}; tuples ${slsa.tuples.length}; engine verdict: none.`,
    `- Reproduce URI: \`dirgha://report/${integrity.report_id}/evidence/<evidence_id>\`.`,
    '',
    '---',
    '',
    EVIDENCE_DISCLAIMER,
  ];
  return lines.join('\n');
}
