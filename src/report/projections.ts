/**
 * Framework projections over `dirgha.evidence/v1`.
 *
 * A projection is a deterministic view: it reads one envelope and adds no facts
 * of its own. EU CRA, IEC 62443-4-2 and NIS2 ship first; the NIS2 view leads
 * with the UK NCSC CAF / Energy Supply-Chain Resilience overlay and the EU CRA
 * view carries the reporting clocks. No row says compliant, passed or clean.
 */
import { clausesFor, type AnnexClauseDefinition } from '../compliance/annex/clauses.js';
import { mapFinding, normalizeMatchKey } from '../compliance/control-mappings.js';
import { CONTROLS } from '../knowledge/controls.js';
import {
  EVIDENCE_DISCLAIMER, addDays, isOpenState, isRealTimestamp, summariseControlStatuses, type ControlObservation, type Coverage, type EvidenceEnvelope, type FindingRecord,
} from './evidence.js';
import { IEC_62443_4_2_MATRIX, NIS2_MATRIX } from './matrices.js';
export type ProjectionFramework = 'eu_cra' | 'iec_62443_4_2' | 'nis2';
export const PROJECTION_FRAMEWORKS: readonly ProjectionFramework[] = ['eu_cra', 'iec_62443_4_2', 'nis2'];
const OBSERVATION_FRAMEWORKS: Record<ProjectionFramework, readonly string[]> = {
  eu_cra: ['eu_cra', 'cra'],
  iec_62443_4_2: ['iec_62443_4_2', 'iec62443'],
  nis2: ['nis2'],
};
export type ProjectionStatus = 'evidenced' | 'finding_open' | 'warning' | 'not_evidenced' | 'not_applicable' | 'undecided';
export const PROJECTION_STATUSES: readonly ProjectionStatus[] = ['evidenced', 'finding_open', 'warning', 'not_evidenced', 'not_applicable', 'undecided'];
export interface ProjectionControl {
  control_id: string; title: string; source: string; framework: string; status: ProjectionStatus; scope: string; tested_item: string;
  evidence_refs: string[]; findings: string[]; reason: string;
}
export interface CraClockRow {
  key: string; kind: 'vulnerability' | 'incident'; awareness_at: string | null; corrective_measure_available_at: string | null;
  notification_at: string | null; reported_to_authority_at: string | null; early_warning_deadline: string | null;
  notification_deadline: string | null; final_update_clock: string; final_update_deadline: string | null;
  notification_status: string; submitted: boolean;
}
function distinct(values: string[]): string[] {
  return [...new Set(values.filter((value) => value.trim() !== ''))];
}
function coverageComplete(coverage: Coverage): boolean {
  return coverage.complete && coverage.requested > 0 && coverage.completed === coverage.requested && coverage.skipped === 0 && coverage.failed === 0;
}
export interface FrameworkProjection {
  schema: 'dirgha.evidence.projection/v1'; framework: ProjectionFramework; framework_version: string; source_schema: 'dirgha.evidence/v1';
  source_report_id: string; source_payload_digest: string; disclaimer: string; overlay: string | null;
  controls: ProjectionControl[]; summary: Record<ProjectionStatus, number>; clocks: CraClockRow[];
}
function scopeOf(envelope: EvidenceEnvelope): string {
  const target = envelope.target_execution_scope;
  return target.asset_id || target.repository || target.artifact_id || target.image || target.service_url || 'target not recorded';
}
function testedItemOf(envelope: EvidenceEnvelope): string {
  const assessment = envelope.framework_assessment_configuration;
  const scanners = assessment.scanner_id.map((id) => `${id}@${assessment.scanner_version[id] ?? 'unknown'}`);
  return scanners.length > 0 ? `scanners: ${scanners.join(', ')}` : 'no scanner recorded';
}
function findingKeys(finding: FindingRecord): string[] {
  return [finding.cwe, finding.rule, finding.category, finding.tool]
    .filter((key): key is string => typeof key === 'string' && key.trim() !== '')
    .map(normalizeMatchKey);
}
function mappedBy(finding: FindingRecord, framework: ProjectionFramework, controlId: string): boolean {
  return finding.framework_mappings.some((entry) => typeof entry.framework === 'string'
    && OBSERVATION_FRAMEWORKS[framework].includes(entry.framework) && entry.control_id === controlId);
}
function craFindings(envelope: EvidenceEnvelope, clause: AnnexClauseDefinition): FindingRecord[] {
  const keys = new Set(clause.mappingKeys.map(normalizeMatchKey));
  return envelope.findings_control_observations.findings.filter((finding) =>
    mappedBy(finding, 'eu_cra', clause.id) || findingKeys(finding).some((key) => keys.has(key)));
}
function iecFindings(envelope: EvidenceEnvelope, clauseId: string): FindingRecord[] {
  return envelope.findings_control_observations.findings.filter((finding) => {
    if (mappedBy(finding, 'iec_62443_4_2', clauseId)) return true;
    return mapFinding({ cwe: finding.cwe, ruleId: finding.rule, category: finding.category, tool: finding.tool }, ['iec62443'])
      .some((mapped) => mapped.controls.includes(clauseId));
  });
}
function nis2Findings(envelope: EvidenceEnvelope, controlId: string): FindingRecord[] {
  return envelope.findings_control_observations.findings.filter((finding) => {
    if (mappedBy(finding, 'nis2', controlId)) return true;
    return mapFinding({ cwe: finding.cwe, ruleId: finding.rule, category: finding.category, tool: finding.tool }, ['nis2'])
      .some((mapped) => mapped.controls.includes(controlId));
  });
}
function statusFor(
  mapped: FindingRecord[], observations: ControlObservation[], envelope: EvidenceEnvelope,
  kind: 'finding' | 'artefact' | 'process', artefact?: 'sbom' | 'scan_coverage', requiresSbom = false,
): { status: ProjectionStatus; reason: string } {
  if (kind === 'process') return { status: 'not_evidenced', reason: 'process obligation: no scanner or policy run produces this evidence' };
  if (kind === 'artefact') {
    const sbom = envelope.appendices.sbom_reference;
    if (artefact === 'sbom') {
      if (sbom.not_applicable) return { status: 'not_applicable', reason: 'no manifest or lockfile in scope' };
      if (!sbom.present) return { status: 'not_evidenced', reason: 'SBOM is absent and declared as a gap' };
      return { status: 'evidenced', reason: `SBOM present (${sbom.format ?? 'unknown format'} ${sbom.version ?? ''})`.trim() };
    }
    const coverage = envelope.framework_assessment_configuration.coverage;
    return coverageComplete(coverage)
      ? { status: 'evidenced', reason: `scan coverage complete: ${coverage.completed}/${coverage.requested} scanners` }
      : { status: 'not_evidenced', reason: `scan coverage incomplete: ${coverage.completed}/${coverage.requested} completed, ${coverage.skipped} skipped, ${coverage.failed} failed` };
  }
  if (requiresSbom && !envelope.appendices.sbom_reference.present) return { status: 'not_evidenced', reason: 'the SBOM artefact this control needs is absent' };
  const open = mapped.filter((finding) => isOpenState(finding.status));
  const unknown = mapped.filter((finding) => finding.status === 'unknown');
  if (open.length > 0) return { status: 'finding_open', reason: `${open.length} open finding(s) map to this control` };
  if (unknown.length > 0) return { status: 'undecided', reason: `${unknown.length} finding(s) have state unknown` };
  if (observations.length > 0) {
    const counts = summariseControlStatuses(observations);
    if (counts.failed > 0) return { status: 'finding_open', reason: `${counts.failed} control observation(s) failed` };
    if (counts.undecided > 0 || counts.error > 0) return { status: 'undecided', reason: `${counts.undecided + counts.error} observation(s) undecided or error` };
    if (counts.warning > 0) return { status: 'warning', reason: `${counts.warning} warning(s); warnings are not failures and not passes` };
    if (counts.passed > 0 && counts.none === 0 && counts.skipped === 0 && counts.not_tested === 0) {
      return { status: 'evidenced', reason: `${counts.passed} passed observation(s) with scope, tested item and evidence` };
    }
    if (counts.not_applicable > 0 && counts.passed === 0 && counts.none === 0 && counts.skipped === 0 && counts.not_tested === 0) {
      return { status: 'not_applicable', reason: 'the control has no subject in this run' };
    }
    return { status: 'not_evidenced', reason: 'no passed observation with evidence; none, skipped and not_tested are not passes' };
  }
  const coverage = envelope.framework_assessment_configuration.coverage;
  if (mapped.length > 0 && coverageComplete(coverage)) return { status: 'evidenced', reason: 'no open finding maps; coverage complete' };
  return { status: 'not_evidenced', reason: coverageComplete(coverage) ? 'no completed evidence maps to this control' : 'coverage incomplete and no observation maps to this control' };
}
function craDeadlines(awarenessAt: string | null): { early_warning_deadline: string | null; notification_deadline: string | null } {
  const anchor = awarenessAt && isRealTimestamp(awarenessAt) ? awarenessAt : null;
  return { early_warning_deadline: anchor ? addDays(anchor, 1) : null, notification_deadline: anchor ? addDays(anchor, 3) : null };
}
function craClocks(envelope: EvidenceEnvelope): CraClockRow[] {
  const disclosure = envelope.vulnerability_remediation_disclosure;
  const submitted = (status: string) => status === 'submitted' || status === 'acknowledged';
  return [
    ...disclosure.vulnerabilities.map((v) => ({
      key: v.vulnerability_id, kind: 'vulnerability' as const, awareness_at: v.awareness_at, corrective_measure_available_at: v.corrective_measure_available_at,
      notification_at: v.notification_at, reported_to_authority_at: v.reported_to_authority_at, ...craDeadlines(v.awareness_at),
      final_update_clock: v.final_update_clock, final_update_deadline: v.final_update_deadline, notification_status: v.notification_status,
      submitted: submitted(v.notification_status),
    })),
    ...disclosure.incidents.map((i) => ({
      key: i.incident_id, kind: 'incident' as const, awareness_at: i.awareness_at, corrective_measure_available_at: null,
      notification_at: i.notification_at, reported_to_authority_at: i.reported_to_authority_at, ...craDeadlines(i.awareness_at),
      final_update_clock: i.final_update_clock, final_update_deadline: i.final_update_deadline, notification_status: i.notification_status,
      submitted: submitted(i.notification_status),
    })),
  ];
}
function frameworkVersion(framework: ProjectionFramework): string {
  if (framework === 'eu_cra') return 'Regulation (EU) 2024/2847';
  if (framework === 'iec_62443_4_2') return 'IEC 62443-4-2:2019';
  return 'Directive (EU) 2022/2555';
}
export function projectFramework(envelope: EvidenceEnvelope, framework: ProjectionFramework): FrameworkProjection {
  const observations = envelope.findings_control_observations.control_observations;
  const controls: ProjectionControl[] = [];
  const push = (controlId: string, title: string, source: string, mapped: FindingRecord[], kind: 'finding' | 'artefact' | 'process', artefact?: 'sbom' | 'scan_coverage', requiresSbom = false) => {
    const processRow = kind === 'process';
    const own = processRow ? [] : observations.filter((o) => o.control_id === controlId && OBSERVATION_FRAMEWORKS[framework].includes(o.framework));
    const mappedFindings = processRow ? [] : mapped;
    const { status, reason } = statusFor(mappedFindings, own, envelope, kind, artefact, requiresSbom);
    const scope = own.length > 0 ? distinct(own.map((o) => o.scope)).join('; ') : scopeOf(envelope);
    const tested = own.length > 0 ? distinct(own.map((o) => o.tested_item)).join('; ') : testedItemOf(envelope);
    const observationFramework = own.length > 0 ? distinct(own.map((o) => o.framework)).join(', ') : framework;
    const evidenceRefs = distinct([...own.flatMap((o) => o.evidence_refs), ...mappedFindings.flatMap((f) => f.evidence)]);
    controls.push({ control_id: controlId, title, source, framework: observationFramework, status, scope, tested_item: tested, evidence_refs: evidenceRefs, findings: mappedFindings.map((f) => f.finding_id), reason });
  };
  if (framework === 'eu_cra') {
    for (const clause of clausesFor('cra')) push(clause.id, clause.title, clause.source, craFindings(envelope, clause), clause.kind, clause.artefact);
  } else if (framework === 'iec_62443_4_2') {
    const annex = new Map(clausesFor('iec62443').map((clause) => [clause.id, clause]));
    for (const entry of IEC_62443_4_2_MATRIX) {
      const clause = annex.get(entry.id);
      push(
        entry.id,
        clause?.title ?? entry.title,
        clause?.source ?? entry.source,
        iecFindings(envelope, entry.id),
        clause?.kind ?? 'finding',
        clause?.artefact,
        clause?.requiresArtefact === 'sbom',
      );
    }
  } else {
    for (const entry of NIS2_MATRIX) {
      push(entry.id, entry.title, entry.source, entry.kind === 'process' ? [] : nis2Findings(envelope, entry.id), entry.kind ?? 'finding');
    }
    const caf: Array<[string, keyof typeof CONTROLS, string[]]> = [
      ['CAF A2', 'caf-a2', ['Art.21(2)(a)', 'Art.21(2)(f)']],
      ['CAF A4', 'caf-a4', ['Art.21(2)(d)', 'Art.21(3)']],
      ['CAF B4', 'caf-b4', ['Art.21(2)(e)', 'Art.21(2)(b)']],
    ];
    for (const [id, key, sources] of caf) {
      const mapped = envelope.findings_control_observations.findings.filter((finding) => sources.some((source) => nis2Findings(envelope, source).includes(finding)));
      push(id, CONTROLS[key].ref, CONTROLS[key].source, mapped, 'finding');
    }
  }
  const summary = Object.fromEntries(PROJECTION_STATUSES.map((status) => [status, 0])) as Record<ProjectionStatus, number>;
  for (const control of controls) summary[control.status] += 1;
  return {
    schema: 'dirgha.evidence.projection/v1', framework, framework_version: frameworkVersion(framework), source_schema: 'dirgha.evidence/v1',
    source_report_id: envelope.document_integrity.report_id, source_payload_digest: envelope.document_integrity.canonical_payload_digest,
    disclaimer: EVIDENCE_DISCLAIMER,
    overlay: framework === 'nis2' ? 'UK NCSC CAF / Energy Supply-Chain Resilience' : framework === 'eu_cra' ? 'EU CRA reporting clocks (24h early warning, 72h notification, 14-day final report)' : null,
    controls, summary, clocks: framework === 'eu_cra' ? craClocks(envelope) : [],
  };
}
export function projectFrameworks(envelope: EvidenceEnvelope): FrameworkProjection[] {
  return PROJECTION_FRAMEWORKS.map((framework) => projectFramework(envelope, framework));
}
