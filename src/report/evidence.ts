/**
 * `dirgha.evidence/v1`: one canonical evidence envelope, thirteen sections.
 *
 * The envelope is the machine-readable audit bundle. Framework views and the
 * Executive 360 dossier are deterministic projections over it and add no facts
 * of their own. Sections 1 and 3 carry the dirgha-identity binding: the fields
 * are defined here and accepted as inputs, with a typed placeholder until the
 * crate API lands (SANC-467).
 *
 * Seven acceptance gates run on every envelope the builder returns. A violation
 * throws `EvidenceAcceptanceError`; nothing is repaired or silently dropped.
 */
import { digest } from '../contract/canonical.js';
export const EVIDENCE_SCHEMA_ID = 'dirgha.evidence/v1';
export const EVIDENCE_SCHEMA_VERSION = '1.0.0';
export const EVIDENCE_SCHEMA_URI = 'urn:dirgha:evidence:1';
export const EVIDENCE_DISCLAIMER =
  'Dirgha produces cryptographically signed, offline-verifiable technical evidence for your engineering, security, and audit teams. Formal conformity declarations, legal attestations, and third-party certifications remain under the authority of your organization and accredited auditors.';
export const EVIDENCE_SECTIONS = [
  'document_integrity', 'report_administration', 'entity_role_boundaries', 'observation_period_clocks', 'target_execution_scope',
  'framework_assessment_configuration', 'security_properties_requirements', 'findings_control_observations', 'evidence_reproducibility',
  'vulnerability_remediation_disclosure', 'exceptions_incidents_corrective_action', 'independent_assurance', 'appendices',
] as const;
export type EvidenceSection = (typeof EVIDENCE_SECTIONS)[number];
export const FINDING_STATES = ['exploitable', 'reachable', 'present', 'unreachable', 'not_applicable', 'unknown'] as const;
export type FindingState = (typeof FINDING_STATES)[number];
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const ENFORCEMENT_DECISIONS = ['allow', 'deny', 'warn', 'error', 'undecided', 'conflict', 'not_evaluated'] as const;
export type EnforcementDecision = (typeof ENFORCEMENT_DECISIONS)[number];
export const CONTROL_STATUSES = ['passed', 'failed', 'warning', 'skipped', 'error', 'not_tested', 'not_applicable', 'undecided', 'none'] as const;
export type ControlStatus = (typeof CONTROL_STATUSES)[number];
export const NOTIFICATION_STATUSES = ['not_submitted', 'submitted', 'acknowledged', 'offline_alert_only'] as const;
export type NotificationStatus = (typeof NOTIFICATION_STATUSES)[number];
export const FINAL_UPDATE_CLOCKS = ['cra_vulnerability_14d_after_corrective_measure', 'cra_severe_incident_1month_after_notification', 'none'] as const;
export type FinalUpdateClock = (typeof FINAL_UPDATE_CLOCKS)[number];
export const VERIFIED_INTERCHANGE_FORMATS = [
  { format: 'sarif', version: '2.1.0', verified: true }, { format: 'cyclonedx', version: '1.6', verified: true },
  { format: 'spdx', version: '2.3', verified: true }, { format: 'gitlab_sast', version: '15.0.0', verified: true },
] as const;
export const ACCEPTANCE_TESTS = [
  'Unknown policy input is a recorded error or `undecided`, never “compliant.” Missing SBOM/production evidence is declared, not silently unscored.',
  'Every reproduce URI resolves to the exact report target; all file exclusions and rule/backend versions can be reconstructed by a third party.',
  'Every CRA vulnerability and incident key is tied to awareness times and the correct final-update clock; an offline alert is not a submitted notification.',
  'Every SBOM notification and tool status keeps software publisher/source/dependency scope and latest SBOM version clear. No free text is promoted to a severity enum.',
  'Every `passed/failed/control status` has an independently defined scope, tested item and evidence. `none` is not passed, zero findings not compliance, warnings and skipped not failures, and taint reachability is not exploitability.',
  'Advisory SLSA verification preserves errors and tuples. Builder identity, subjects and dependencies fail closed appropriately. An engine attaches **no engine verdict**.',
  'A `complete` advisory review means contract-faithful evidence leads, not all possible controls automatically passing; an operational, legal or independent audit remains separately named.',
] as const;
export interface AvatarDelegationLink {
  identity_id: string; avatar_id: string; delegation_digest: string; parent_identity_id: string | null; issued_at_utc: string | null;
  status: 'placeholder' | 'verified' | 'unverified';
}
export interface DocumentIntegrity {
  report_id: string; schema_id: typeof EVIDENCE_SCHEMA_ID; schema_version: string; canonical_payload_digest: string; signature: string | null;
  signer_id: string; signing_certificate_chain: string[]; signing_key_id: string | null; trusted_timestamp: string | null; issued_at_utc: string;
  supersedes_report_id: string | null; revocation_status: 'active' | 'revoked' | 'superseded'; revocation_reason: string | null; amendment_record: string[];
  identity_id: string | null; posture_attestation_digest: string | null; avatar_delegation_chain: AvatarDelegationLink[];
  identity_binding_status: 'placeholder' | 'attested';
}
export interface ReportAdministration {
  title: string; classification: string; distribution: string[]; evidence_owner: string; approver: string | null; report_purpose: string;
  review_status: 'draft' | 'in_review' | 'complete'; retention_period: string; document_control_version: string;
  disclaimer: typeof EVIDENCE_DISCLAIMER; report_marker: 'partial' | 'completed' | 'signed_assurance';
}
export interface EntityRoleBoundaries {
  organization: string; legal_entity: string | null; address: string | null; role: string; responsibility: string; system_boundary: string;
  inventory_scope: string[]; exclusions: string[]; third_party_backend: string[]; mcp_boundary: string; policy_decision_point: string;
  enforcement_point: string; customer_operational_responsibilities: string[]; cots_and_third_party_components: string[];
  component_type: ComponentType | null; component_boundary: string | null; trust_interfaces: string[]; intended_operational_environment: string;
  associated_risks: string[]; manufacturer_contact: string | null; importer_distributor: string | null; workstation_identity_id: string | null;
}
export type ComponentType = 'software_application' | 'host_device' | 'network_device' | 'embedded_device';
export interface ObservationPeriodClocks {
  started_at_utc: string; completed_at_utc: string; evidence_cutoff: string; timezone: string; wall_duration_ms: number;
  test_run_at: string; commit_timestamp: string | null; report_generation_duration: number;
}
export interface TargetExecutionScope {
  asset_id: string; repository: string | null; url: string | null; ref: string | null; sha: string | null; artifact_id: string | null;
  artifact_digest: string | null; image: string | null; image_digest: string | null; service_url: string | null; route: string | null;
  decision_id: string | null; language: string[]; runtime: string[]; versions: Record<string, string>; compiler_dependencies: string[];
  build_dependencies: string[]; architecture: string | null; asset_path: string | null; asset_inode: string | null;
  included_files: string[]; excluded_files: string[]; excluded_patterns: string[]; exclusion_mtimes: ExclusionMtime[];
  network_environment: string; airgap_status: 'airgapped' | 'connected' | 'unknown'; customer_environment: string;
}
export interface ExclusionMtime { kind: string; mtime: string }
export interface EvidenceGap { kind: 'sbom' | 'production_evidence' | 'scanner' | 'policy_input' | 'other'; declared: boolean; reason: string }
export interface InterchangeFormat { format: 'sarif' | 'cyclonedx' | 'spdx' | 'gitlab_sast'; version: string; verified: boolean }
export interface ExternalDependencyPin { name: string; pin: string }
export interface Coverage { requested: number; completed: number; skipped: number; failed: number; complete: boolean }
export interface FrameworkAssessmentConfiguration {
  framework_id: string[]; framework_version: string; control_ids: string[]; regulatory_scope: string[]; intended_product_class: string | null;
  security_level_target: string | null; assessment_method: string; assessor: string; control_status: Record<ControlStatus, number>; coverage: Coverage;
  unsupported_reason: string | null; scanner_id: string[]; scanner_version: Record<string, string>; ruleset_id: string | null; ruleset_version: string | null;
  ruleset_digest: string | null; policy_bundle: string | null; policy_revision: string | null; policy_signature: string | null;
  build_policy: string | null; signature_policy: string | null; threshold_mode: string;
  template_hash: string | null; backend_version: string | null; vulnerability_database: string | null; vulnerability_database_version: string | null;
  vulnerability_database_snapshot: string | null; typosquat_policy: string | null; hash_pinning: string | null;
  external_dependency_pins: ExternalDependencyPin[]; mcp_rule_ids: string[];
  policy_disclosure: string; control_set_hash: string | null; evidence_gaps: EvidenceGap[];
  interchange_formats: InterchangeFormat[]; production_evidence_present: boolean;
}
export interface SecurityPropertiesRequirements {
  intended_use: string; reasonably_foreseeable_misuse: string[]; risk_assessment: string; security_requirements: string[]; assumptions: string[];
  security_objectives: string[]; architecture: string; components: string[]; trust_zones: string[]; conduits: string[];
  essential_requirement_crosswalk: Array<Record<string, unknown>>; residual_security_properties: string[]; residual_risks: string[];
}
export interface FindingRecord {
  finding_id: string; stable_fingerprint: string; observed_at: string; framework_mappings: Array<Record<string, unknown>>; control_id: string | null;
  test_id: string | null; decision_id: string | null; classification: string; category: string | null; cwe: string | null; status: FindingState;
  severity: Severity; score: number | null; score_scale: string | null; score_version: string | null; enforcement_decision: EnforcementDecision;
  executed_or_warn_only: 'executed' | 'warn_only' | 'not_executed'; target: string; evidence: string[]; rule: string | null; tool: string;
  database: string | null; description: string; affected_component: string | null; verification_status: 'supplied' | 'verified' | 'cannot_verify';
  unsupported_tests: string[]; limitations: string[]; remediation: string | null; risk_disposition: string | null; owner: string | null;
  due_at: string | null; sla_at: string | null; detection_at: string | null; discovered_at: string | null; first_seen: string | null;
  last_seen: string | null; reopened_at: string | null; changed_at: string | null; verified_at: string | null; scanner_resolution: string | null;
  executed_at: string | null; approved_at: string | null; closed_at: string | null; exception_id: string | null;
  reachability: 'reachable' | 'unreachable' | 'unknown' | 'not_applicable'; exploitability: 'exploitable' | 'not_exploitable' | 'unknown';
  execution_proof: string | null; reproduce_uri: string; policy_input_status: 'complete' | 'missing' | 'unknown' | 'error';
}
export interface ControlObservation {
  control_id: string; framework: string; status: ControlStatus; scope: string; tested_item: string; evidence_refs: string[]; reason: string;
}
export interface FindingsControlObservations { findings: FindingRecord[]; control_observations: ControlObservation[] }
export interface EvidenceRecord {
  evidence_id: string; reproduce_uri: string; target_ref: string; artifact_digest: string | null; command: string; working_directory: string;
  flags: string[]; standard_hashes: Record<string, unknown>; module_hashes: Record<string, unknown>; technical_file_hashes: Record<string, unknown>;
  evidence_hashes: Record<string, unknown>; observable_test_detail: string; procedure: string; script: string | null; macro: string | null;
  scope_check_id: string | null; network_captures: string[]; object_lists: string[]; diagnostic_output: string | null; sanitized_log: string | null;
  configuration: Record<string, unknown>; rule_deltas: string[]; input_and_environment: string[]; time_synchronization: string;
  expected_observed_result: string; reproduction_steps: string[]; sensitive_evidence_redaction: string; retention: string; deletion: string;
  offline_signature_validation: string; deletion_audit_trail: string[]; build_renderer: string | null; producer_application: string; producer_version: string;
}
export interface EvidenceReproducibility { evidence: EvidenceRecord[] }
export interface VulnerabilityRecord {
  vulnerability_id: string; advisory: string | null; cve: string | null; ghsa: string | null;
  reachability: 'reachable' | 'unreachable' | 'unknown' | 'not_applicable'; reachability_evidence: string[];
  exploitability: 'exploitable' | 'not_exploitable' | 'unknown'; owner_reachability_rationale: string | null; patch: string | null;
  fix_version: string | null; upgrade_state: string | null; test_state: string | null; deployment_state: string | null; backport_policy: string | null;
  disclosure_intake: string | null; disclosure_contact: string | null; correction_timeline: string | null; remediation_timeline: string | null;
  acknowledgement_at: string | null; remediated_at: string | null; awareness_at: string | null; corrective_measure_available_at: string | null;
  reported_to_authority_at: string | null; notification_at: string | null; final_update_clock: FinalUpdateClock; final_update_deadline: string | null;
  notification_status: NotificationStatus; signed_notification_id: string | null; signed_notification_receipt: string | null;
  public_advisory: string | null; csaf: string | null; vex: string | null;
}
export interface CraIncidentRecord {
  incident_id: string; awareness_at: string | null; reported_to_authority_at: string | null; notification_at: string | null;
  final_update_clock: FinalUpdateClock; final_update_deadline: string | null; notification_status: NotificationStatus;
  signed_notification_id: string | null; signed_notification_receipt: string | null; containment: string; isolation: string; recovery: string;
  root_cause: string; corrective_action: string[]; effectiveness_check: string | null; reporting_delays: string[];
}
export interface SbomNotification {
  software_publisher: string; source: string; dependency_scope: 'direct' | 'transitive' | 'both' | 'unknown'; latest_sbom_version: string;
  tool_status: 'completed' | 'skipped' | 'failed' | 'not_run'; notified_at: string | null; receipt_id: string | null;
}
export interface ToolStatusRecord { tool_id: string; version: string | null; status: 'completed' | 'skipped' | 'failed' | 'not_run'; reason: string | null }
export interface VulnerabilityRemediationDisclosure {
  vulnerabilities: VulnerabilityRecord[]; incidents: CraIncidentRecord[]; sbom_notification: SbomNotification | null; tool_status: ToolStatusRecord[];
  operational_readiness: string | null; coordinated_disclosure_details: string[];
}
export interface ExceptionRecord {
  exception_id: string; control_id: string; requested_by: string; approver: string | null; justification: string; compensating_controls: string[];
  risk_acceptance_owner: string | null; starts_at: string; expires_at: string; review_at: string | null; renewal_history: string[];
  revocation: boolean; revocation_reason: string | null; changed_re_evaluation: string[];
}
export interface IncidentRecord {
  incident_id: string; containment: string; isolation: string; recovery: string; reopened: boolean; follow_through: string;
  owner_action_evidence: string[]; incident_authority: string | null; notification_status: NotificationStatus; root_cause: string;
  corrective_action: string[]; effectiveness_check: string | null; reporting_delays: string[];
}
export interface ExceptionsIncidentsCorrectiveAction { exceptions: ExceptionRecord[]; incidents: IncidentRecord[] }
export interface AssuranceBlock {
  kind: 'eu_declaration_of_conformity' | 'customer_isms_scope_soa' | 'accredited_certification_body_certificate' | 'soc_auditor_opinion';
  authority: 'customer' | 'accredited_body' | 'not_authored_by_tool'; status: 'not_authored_by_tool' | 'customer_supplied' | 'external_body_supplied';
  opinion: null; document_reference: string | null;
}
export interface SeparateAudits { operational: string; legal: string; independent: string }
export interface IndependentAssurance { blocks: AssuranceBlock[]; separate_audits: SeparateAudits }
export interface SbomReference {
  present: boolean; format: 'cyclonedx-1.6' | 'spdx-2.3' | 'spdx-3.0.1' | null; version: string | null; digest: string | null;
  latest_version: string | null; not_applicable: boolean;
}
export interface SlsaTuple { builder_id: string | null; subject_digest: string | null; dependency_digests: string[] }
export interface SlsaVerification { advisory: true; errors: string[]; tuples: SlsaTuple[]; verified: boolean; engine_verdict: null }
export interface Appendices {
  source_urls_and_versions: Array<Record<string, unknown>>; official_regulation_article_annex: string[]; control_mapping_rationale: string[];
  unsupported_not_tested: string[]; sample_selection: string; test_population: string; deviations: string[]; evidence_location: string;
  retention: string; residual_risks: string[]; residual_security_properties: string[]; known_limitations: string[];
  signature_validation_procedure: string; responsible_role: string; sbom_reference: SbomReference; slsa_provenance_reference: string | null;
  disclosure_receipt_reference: string[]; external_certificate_reference: string[]; declared_gaps: EvidenceGap[]; slsa_verification: SlsaVerification;
}
export interface EvidenceEnvelope {
  schema_id: typeof EVIDENCE_SCHEMA_ID; schema_version: typeof EVIDENCE_SCHEMA_VERSION; document_integrity: DocumentIntegrity;
  report_administration: ReportAdministration; entity_role_boundaries: EntityRoleBoundaries; observation_period_clocks: ObservationPeriodClocks;
  target_execution_scope: TargetExecutionScope; framework_assessment_configuration: FrameworkAssessmentConfiguration;
  security_properties_requirements: SecurityPropertiesRequirements; findings_control_observations: FindingsControlObservations;
  evidence_reproducibility: EvidenceReproducibility; vulnerability_remediation_disclosure: VulnerabilityRemediationDisclosure;
  exceptions_incidents_corrective_action: ExceptionsIncidentsCorrectiveAction; independent_assurance: IndependentAssurance; appendices: Appendices;
}
export interface EvidenceEnvelopeInput {
  integrity: Partial<DocumentIntegrity> & Pick<DocumentIntegrity, 'report_id' | 'issued_at_utc' | 'signer_id'>;
  administration: Partial<ReportAdministration> & Pick<ReportAdministration, 'title' | 'evidence_owner'>;
  entity?: Partial<EntityRoleBoundaries>; period?: Partial<ObservationPeriodClocks>; target?: Partial<TargetExecutionScope>;
  assessment?: Partial<FrameworkAssessmentConfiguration>; security?: Partial<SecurityPropertiesRequirements>;
  findings?: Partial<FindingsControlObservations>; evidence?: Partial<EvidenceReproducibility>;
  vulnerability?: Partial<VulnerabilityRemediationDisclosure>; exceptions?: Partial<ExceptionsIncidentsCorrectiveAction>;
  assurance?: { blocks?: AssuranceBlock[]; separate_audits?: Partial<SeparateAudits> }; appendices?: Partial<Appendices>;
}
export interface AcceptanceViolation { gate: number; code: string; message: string }
export class EvidenceAcceptanceError extends Error {
  constructor(readonly violations: AcceptanceViolation[]) {
    super(`the evidence envelope failed ${violations.length} acceptance gate(s):\n- ${violations.map((v) => `[${v.gate}] ${v.code}: ${v.message}`).join('\n- ')}`);
    this.name = 'EvidenceAcceptanceError';
  }
}
const OPEN_STATES: ReadonlySet<string> = new Set(['exploitable', 'reachable', 'present']);
const SEVERITY_SET: ReadonlySet<string> = new Set(SEVERITIES);
const CONTROL_STATUS_SET: ReadonlySet<string> = new Set(CONTROL_STATUSES);
const ENFORCEMENT_SET: ReadonlySet<string> = new Set(ENFORCEMENT_DECISIONS);
const NOTIFICATION_SET: ReadonlySet<string> = new Set(NOTIFICATION_STATUSES);
const ASSURANCE_KINDS = ['eu_declaration_of_conformity', 'customer_isms_scope_soa', 'accredited_certification_body_certificate', 'soc_auditor_opinion'] as const;
export function isOpenState(state: FindingState): boolean {
  return OPEN_STATES.has(state);
}
export function summariseControlStatuses(observations: readonly ControlObservation[]): Record<ControlStatus, number> {
  const counts = Object.fromEntries(CONTROL_STATUSES.map((status) => [status, 0])) as Record<ControlStatus, number>;
  for (const observation of observations) if (CONTROL_STATUS_SET.has(observation.status)) counts[observation.status] += 1;
  return counts;
}
export function resolveReproduceUri(envelope: EvidenceEnvelope, uri: string): EvidenceRecord | null {
  const match = /^dirgha:\/\/report\/([^/]+)\/evidence\/([^/]+)$/.exec(uri);
  if (!match || match[1] !== envelope.document_integrity.report_id) return null;
  const rows = envelope.evidence_reproducibility.evidence.filter((row) => row.reproduce_uri === uri && row.evidence_id === match[2]);
  return rows.length === 1 ? rows[0]! : null;
}
function iso(date: Date): string {
  return date.toISOString().replace('.000Z', 'Z');
}
export function isRealTimestamp(value: string): boolean {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z$/.exec(value);
  const ms = Date.parse(value);
  if (!match || Number.isNaN(ms)) return false;
  const date = new Date(ms);
  return date.getUTCFullYear() === Number(match[1]) && date.getUTCMonth() + 1 === Number(match[2]) && date.getUTCDate() === Number(match[3])
    && date.getUTCHours() === Number(match[4]) && date.getUTCMinutes() === Number(match[5]) && date.getUTCSeconds() === Number(match[6]);
}
export function addDays(isoTimestamp: string, days: number): string {
  return iso(new Date(Date.parse(isoTimestamp) + days * 86_400_000));
}
export function addMonths(isoTimestamp: string, months: number): string {
  const date = new Date(isoTimestamp);
  const day = date.getUTCDate();
  date.setUTCDate(1);
  date.setUTCMonth(date.getUTCMonth() + months);
  const last = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 0)).getUTCDate();
  date.setUTCDate(Math.min(day, last));
  return iso(date);
}
export function acceptanceViolations(envelope: EvidenceEnvelope): AcceptanceViolation[] {
  const violations: AcceptanceViolation[] = [];
  const add = (gate: number, code: string, message: string) => violations.push({ gate, code, message });
  const { findings, control_observations } = envelope.findings_control_observations;
  const assessment = envelope.framework_assessment_configuration;
  const appendices = envelope.appendices;
  const target = envelope.target_execution_scope;
  const admin = envelope.report_administration;
  const integrity = envelope.document_integrity;
  const evidence = envelope.evidence_reproducibility.evidence;
  const evidenceIds = new Set(evidence.map((row) => row.evidence_id));
  const disclosure = envelope.vulnerability_remediation_disclosure;
  const gaps = [...assessment.evidence_gaps, ...appendices.declared_gaps];
  if (integrity.identity_binding_status === 'attested' && (!integrity.identity_id || !integrity.posture_attestation_digest)) add(7, 'identity_attested_without_evidence', 'attested identity binding needs identity_id and posture_attestation_digest');
  if (integrity.identity_binding_status === 'placeholder' && (integrity.identity_id || integrity.posture_attestation_digest || integrity.avatar_delegation_chain.length > 0)) add(7, 'identity_placeholder_with_fields', 'placeholder identity binding carries no identity fields');
  for (const finding of findings) {
    if (!ENFORCEMENT_SET.has(finding.enforcement_decision) || (finding.enforcement_decision as string) === 'compliant') add(1, 'policy_input_not_undecided', `${finding.finding_id}: '${finding.enforcement_decision}' is not a recorded decision`);
    if (finding.policy_input_status !== 'complete' && finding.enforcement_decision !== 'error' && finding.enforcement_decision !== 'undecided') add(1, 'policy_input_not_undecided', `${finding.finding_id}: policy input '${finding.policy_input_status}' decided '${finding.enforcement_decision}'`);
  }
  for (const observation of control_observations) if ((observation.status as string) === 'compliant') add(1, 'compliant_status_forbidden', `${observation.control_id}: 'compliant' is not a control status`);
  if (!appendices.sbom_reference.present && !appendices.sbom_reference.not_applicable && !gaps.some((gap) => gap.kind === 'sbom' && gap.declared)) add(1, 'sbom_gap_undeclared', 'the SBOM is absent and no declared gap records it');
  if (!assessment.production_evidence_present && !gaps.some((gap) => gap.kind === 'production_evidence' && gap.declared)) add(1, 'production_gap_undeclared', 'production evidence is absent and no declared gap records it');
  const targetRef = target.asset_id || target.repository || target.artifact_id || target.image || target.service_url;
  if (!targetRef) add(2, 'target_missing', 'no target reference is recorded');
  if (target.included_files.length === 0) add(2, 'included_files_missing', 'included_files is empty');
  const versionFields: Array<[string, unknown]> = [
    ['scanner_id', assessment.scanner_id.length], ['scanner_version', Object.keys(assessment.scanner_version).length], ['ruleset_id', assessment.ruleset_id], ['ruleset_version', assessment.ruleset_version],
    ['ruleset_digest', assessment.ruleset_digest], ['backend_version', assessment.backend_version], ['policy_bundle', assessment.policy_bundle], ['policy_revision', assessment.policy_revision], ['policy_signature', assessment.policy_signature],
  ];
  for (const [name, value] of versionFields) if (!value) add(2, 'version_missing', `${name} is not recorded`);
  if (evidence.length === 0) add(2, 'evidence_missing', 'no evidence rows are recorded');
  for (const row of evidence) {
    if (!resolveReproduceUri(envelope, row.reproduce_uri)) add(2, 'reproduce_uri_unresolved', `${row.evidence_id}: ${row.reproduce_uri} does not resolve`);
    if (row.target_ref !== targetRef) add(2, 'reproduce_target_mismatch', `${row.evidence_id}: target_ref '${row.target_ref}' is not '${targetRef}'`);
  }
  for (const finding of findings) if (!resolveReproduceUri(envelope, finding.reproduce_uri)) add(2, 'reproduce_uri_unresolved', `${finding.finding_id}: ${finding.reproduce_uri} does not resolve`);
  for (const finding of findings) if (finding.target !== targetRef) add(2, 'reproduce_target_mismatch', `${finding.finding_id}: target '${finding.target}' is not '${targetRef}'`);
  const checkNotification = (id: string, row: { notification_status: NotificationStatus; reported_to_authority_at: string | null; signed_notification_id: string | null; signed_notification_receipt: string | null }) => {
    if (!NOTIFICATION_SET.has(row.notification_status)) add(3, 'notification_status_unknown', `${id}: '${row.notification_status}' is not a notification status`);
    if ((row.notification_status === 'submitted' || row.notification_status === 'acknowledged') && (!row.reported_to_authority_at || !row.signed_notification_id || !row.signed_notification_receipt)) add(3, 'submission_without_receipt', `${id}: '${row.notification_status}' needs a reported time, notification id and receipt`);
    if (row.notification_status === 'offline_alert_only' && (row.reported_to_authority_at || row.signed_notification_id || row.signed_notification_receipt)) add(3, 'offline_alert_counted_as_submitted', `${id}: an offline alert is not a submitted notification`);
  };
  const checkTimestamps = (id: string, fields: Array<[string, string | null]>) => {
    for (const [field, value] of fields) if (value !== null && !isRealTimestamp(value)) add(3, 'cra_timestamp_invalid', `${id}: ${field} '${value}' is not a real timestamp`);
  };
  for (const vuln of disclosure.vulnerabilities) {
    if (!vuln.awareness_at) add(3, 'cra_awareness_missing', `${vuln.vulnerability_id}: awareness_at is required`);
    checkTimestamps(vuln.vulnerability_id, [['awareness_at', vuln.awareness_at], ['corrective_measure_available_at', vuln.corrective_measure_available_at], ['notification_at', vuln.notification_at], ['reported_to_authority_at', vuln.reported_to_authority_at], ['final_update_deadline', vuln.final_update_deadline]]);
    if (vuln.final_update_clock !== 'none' && vuln.final_update_clock !== 'cra_vulnerability_14d_after_corrective_measure') add(3, 'cra_clock_unknown', `${vuln.vulnerability_id}: '${vuln.final_update_clock}' is not a CRA vulnerability clock`);
    if (vuln.final_update_clock === 'cra_vulnerability_14d_after_corrective_measure') {
      if (!vuln.corrective_measure_available_at) add(3, 'cra_clock_anchor_missing', `${vuln.vulnerability_id}: the 14-day clock needs corrective_measure_available_at`);
      const expected = vuln.corrective_measure_available_at && isRealTimestamp(vuln.corrective_measure_available_at) ? addDays(vuln.corrective_measure_available_at, 14) : null;
      if (vuln.final_update_deadline !== expected) add(3, 'cra_final_update_clock_wrong', `${vuln.vulnerability_id}: deadline ${vuln.final_update_deadline} is not ${expected}`);
    }
    checkNotification(vuln.vulnerability_id, vuln);
  }
  for (const incident of disclosure.incidents) {
    if (!incident.awareness_at) add(3, 'cra_awareness_missing', `${incident.incident_id}: awareness_at is required`);
    checkTimestamps(incident.incident_id, [['awareness_at', incident.awareness_at], ['notification_at', incident.notification_at], ['reported_to_authority_at', incident.reported_to_authority_at], ['final_update_deadline', incident.final_update_deadline]]);
    if (incident.final_update_clock !== 'none' && incident.final_update_clock !== 'cra_severe_incident_1month_after_notification') add(3, 'cra_clock_unknown', `${incident.incident_id}: '${incident.final_update_clock}' is not a CRA incident clock`);
    if (incident.final_update_clock === 'cra_severe_incident_1month_after_notification') {
      if (!incident.notification_at) add(3, 'cra_clock_anchor_missing', `${incident.incident_id}: the 1-month clock needs notification_at`);
      const expected = incident.notification_at && isRealTimestamp(incident.notification_at) ? addMonths(incident.notification_at, 1) : null;
      if (incident.final_update_deadline !== expected) add(3, 'cra_final_update_clock_wrong', `${incident.incident_id}: deadline ${incident.final_update_deadline} is not ${expected}`);
    }
    checkNotification(incident.incident_id, incident);
  }
  for (const finding of findings) if (!SEVERITY_SET.has(finding.severity)) add(4, 'severity_not_enum', `${finding.finding_id}: severity '${finding.severity}' is not a severity enum value`);
  const notification = disclosure.sbom_notification;
  if (appendices.sbom_reference.present && !notification) add(4, 'sbom_notification_missing', 'the SBOM is present but no sbom_notification keeps publisher, source and dependency scope');
  if (notification) {
    if (!notification.software_publisher || !notification.source || !notification.dependency_scope || !notification.latest_sbom_version) add(4, 'sbom_notification_scope_missing', 'sbom_notification needs software_publisher, source, dependency_scope and latest_sbom_version');
    if (appendices.sbom_reference.latest_version && notification.latest_sbom_version !== appendices.sbom_reference.latest_version) add(4, 'sbom_latest_version_mismatch', `sbom_notification latest '${notification.latest_sbom_version}' is not '${appendices.sbom_reference.latest_version}'`);
  }
  for (const tool of disclosure.tool_status) if (!['completed', 'skipped', 'failed', 'not_run'].includes(tool.status)) add(4, 'tool_status_not_enum', `${tool.tool_id}: '${tool.status}' is not a tool status`);
  const counts = summariseControlStatuses(control_observations);
  for (const status of CONTROL_STATUSES) if (assessment.control_status[status] !== counts[status]) add(5, 'control_summary_mismatch', `control_status.${status} is ${assessment.control_status[status]}, observations give ${counts[status]}`);
  for (const observation of control_observations) {
    if (!CONTROL_STATUS_SET.has(observation.status)) add(5, 'control_status_unknown', `${observation.control_id}: '${observation.status}' is not a control status`);
    if (!observation.scope || !observation.tested_item || observation.evidence_refs.length === 0 || observation.evidence_refs.some((ref) => !evidenceIds.has(ref))) add(5, 'control_status_without_evidence', `${observation.control_id}: status '${observation.status}' needs scope, tested_item and evidence_refs that resolve`);
  }
  for (const finding of findings) if ((finding.exploitability === 'exploitable' || finding.status === 'exploitable') && (finding.executed_or_warn_only !== 'executed' || !finding.execution_proof || (finding.status === 'exploitable' && finding.exploitability === 'not_exploitable'))) add(5, 'reachability_is_not_exploitability', `${finding.finding_id}: exploitability requires an executed check and an execution proof`);
  const slsa = appendices.slsa_verification;
  if (slsa.engine_verdict !== null) add(6, 'engine_verdict_attached', 'SLSA verification must carry no engine verdict');
  if (slsa.advisory !== true) add(6, 'slsa_not_advisory', 'SLSA verification is advisory');
  if (slsa.errors.length > 0 && slsa.verified) add(6, 'slsa_errors_ignored', 'SLSA verification has errors but is marked verified');
  if (slsa.verified && slsa.tuples.length === 0) add(6, 'slsa_failed_open', 'SLSA verification is marked verified with no tuples');
  for (const tuple of slsa.tuples) if (slsa.verified && (!tuple.builder_id?.trim() || !tuple.subject_digest?.trim() || tuple.dependency_digests.length === 0 || tuple.dependency_digests.some((digest) => !digest.trim()))) add(6, 'slsa_failed_open', 'SLSA verification is marked verified with an incomplete or blank builder, subject or dependency tuple');
  if (admin.disclaimer !== EVIDENCE_DISCLAIMER) add(7, 'disclaimer_mismatch', 'Section 2 disclaimer is not the approved wording');
  const complete = admin.review_status === 'complete' || admin.report_marker === 'completed' || admin.report_marker === 'signed_assurance';
  if (complete) {
    if (evidence.length === 0) add(7, 'complete_without_evidence', 'a complete review needs contract-faithful evidence rows');
    if (!integrity.signature) add(7, 'complete_without_signature', 'a complete review needs a signature');
    for (const kind of ASSURANCE_KINDS) {
      const block = envelope.independent_assurance.blocks.find((entry) => entry.kind === kind);
      if (!block) add(7, 'assurance_block_missing', `${kind} is not named in Section 12`);
      else if ((block.authority as string) === 'tool' || block.opinion !== null) add(7, 'tool_authored_assurance_opinion', `${kind}: tools must not author or infer an opinion`);
    }
    for (const key of ['operational', 'legal', 'independent'] as const) if (!envelope.independent_assurance.separate_audits[key]) add(7, 'separate_audit_not_named', `the ${key} audit is not named separately`);
    for (const observation of control_observations) if (observation.status === 'passed' && observation.evidence_refs.length === 0) add(7, 'complete_promotes_controls', `${observation.control_id}: completion cannot promote a control without evidence`);
  }
  return violations;
}
export function buildEvidenceEnvelope(input: EvidenceEnvelopeInput): EvidenceEnvelope {
  const issued = input.integrity.issued_at_utc;
  const integrity: DocumentIntegrity = {
    schema_id: EVIDENCE_SCHEMA_ID, schema_version: EVIDENCE_SCHEMA_VERSION, canonical_payload_digest: '', signature: null,
    signing_certificate_chain: [], signing_key_id: null, trusted_timestamp: null, supersedes_report_id: null, revocation_status: 'active',
    revocation_reason: null, amendment_record: [], identity_id: null, posture_attestation_digest: null, avatar_delegation_chain: [],
    identity_binding_status: 'placeholder', ...input.integrity,
  };
  if (input.integrity.identity_binding_status === undefined && (integrity.identity_id || integrity.posture_attestation_digest || integrity.avatar_delegation_chain.length > 0)) {
    integrity.identity_binding_status = 'attested';
  }
  const administration: ReportAdministration = {
    classification: 'internal', distribution: [], approver: null, report_purpose: 'technical evidence', review_status: 'draft',
    retention_period: '10 years', document_control_version: '1.0', report_marker: 'partial', ...input.administration, disclaimer: EVIDENCE_DISCLAIMER,
  };
  const entity: EntityRoleBoundaries = {
    organization: '', legal_entity: null, address: null, role: '', responsibility: '', system_boundary: '', inventory_scope: [], exclusions: [],
    third_party_backend: [], mcp_boundary: '', policy_decision_point: '', enforcement_point: '', customer_operational_responsibilities: [],
    cots_and_third_party_components: [], component_type: null, component_boundary: null, trust_interfaces: [], intended_operational_environment: '',
    associated_risks: [], manufacturer_contact: null, importer_distributor: null, workstation_identity_id: integrity.identity_id, ...input.entity,
  };
  if (entity.workstation_identity_id === null && integrity.identity_id) entity.workstation_identity_id = integrity.identity_id;
  const period: ObservationPeriodClocks = {
    started_at_utc: issued, completed_at_utc: issued, evidence_cutoff: issued, timezone: 'UTC', wall_duration_ms: 0, test_run_at: issued,
    commit_timestamp: null, report_generation_duration: 0, ...input.period,
  };
  const target: TargetExecutionScope = {
    asset_id: '', repository: null, url: null, ref: null, sha: null, artifact_id: null, artifact_digest: null, image: null, image_digest: null,
    service_url: null, route: null, decision_id: null, language: [], runtime: [], versions: {}, compiler_dependencies: [], build_dependencies: [],
    architecture: null, asset_path: null, asset_inode: null, included_files: [], excluded_files: [], excluded_patterns: [], exclusion_mtimes: [],
    network_environment: 'unspecified', airgap_status: 'unknown', customer_environment: 'unspecified', ...input.target,
  };
  const observations = input.findings?.control_observations ?? [];
  const assessment: FrameworkAssessmentConfiguration = {
    framework_id: [], framework_version: '1.0', control_ids: [], regulatory_scope: [], intended_product_class: null, security_level_target: null,
    assessment_method: 'automated_evidence', assessor: 'arniko', coverage: { requested: 0, completed: 0, skipped: 0, failed: 0, complete: false },
    unsupported_reason: null, scanner_id: [], scanner_version: {}, ruleset_id: null, ruleset_version: null, ruleset_digest: null, policy_bundle: null,
    policy_revision: null, policy_signature: null, build_policy: null, signature_policy: null, threshold_mode: 'report_only', template_hash: null, backend_version: null,
    vulnerability_database: null, vulnerability_database_version: null, vulnerability_database_snapshot: null, typosquat_policy: null, hash_pinning: null,
    external_dependency_pins: [], mcp_rule_ids: [], policy_disclosure: 'unspecified',
    control_set_hash: null, evidence_gaps: [], production_evidence_present: false, ...input.assessment,
    control_status: summariseControlStatuses(observations), interchange_formats: [...VERIFIED_INTERCHANGE_FORMATS],
  };
  const security: SecurityPropertiesRequirements = {
    intended_use: '', reasonably_foreseeable_misuse: [], risk_assessment: '', security_requirements: [], assumptions: [], security_objectives: [],
    architecture: '', components: [], trust_zones: [], conduits: [], essential_requirement_crosswalk: [], residual_security_properties: [],
    residual_risks: [], ...input.security,
  };
  const findingsSection: FindingsControlObservations = { findings: input.findings?.findings ?? [], control_observations: observations };
  const evidenceSection: EvidenceReproducibility = { evidence: input.evidence?.evidence ?? [] };
  const disclosure: VulnerabilityRemediationDisclosure = {
    vulnerabilities: [], incidents: [], sbom_notification: null, tool_status: [], operational_readiness: null, coordinated_disclosure_details: [], ...input.vulnerability,
  };
  const exceptionsSection: ExceptionsIncidentsCorrectiveAction = { exceptions: [], incidents: [], ...input.exceptions };
  const assurance: IndependentAssurance = {
    blocks: input.assurance?.blocks ?? [], separate_audits: { operational: '', legal: '', independent: '', ...input.assurance?.separate_audits },
  };
  const appendices: Appendices = {
    source_urls_and_versions: [], official_regulation_article_annex: [], control_mapping_rationale: [], unsupported_not_tested: [],
    sample_selection: 'all included files', test_population: 'included files', deviations: [], evidence_location: 'evidence_reproducibility.evidence',
    retention: '10 years', residual_risks: [], residual_security_properties: [], known_limitations: [],
    signature_validation_procedure: 'Recompute canonical_payload_digest over the canonical JSON with canonical_payload_digest empty and signature null, then verify signature with the key named by signer_id.',
    responsible_role: 'evidence owner', sbom_reference: { present: false, format: null, version: null, digest: null, latest_version: null, not_applicable: false },
    slsa_provenance_reference: null, disclosure_receipt_reference: [], external_certificate_reference: [], declared_gaps: [],
    slsa_verification: { advisory: true, errors: [], tuples: [], verified: false, engine_verdict: null }, ...input.appendices,
  };
  const envelope: EvidenceEnvelope = {
    schema_id: EVIDENCE_SCHEMA_ID, schema_version: EVIDENCE_SCHEMA_VERSION, document_integrity: integrity, report_administration: administration,
    entity_role_boundaries: entity, observation_period_clocks: period, target_execution_scope: target, framework_assessment_configuration: assessment,
    security_properties_requirements: security, findings_control_observations: findingsSection, evidence_reproducibility: evidenceSection,
    vulnerability_remediation_disclosure: disclosure, exceptions_incidents_corrective_action: exceptionsSection, independent_assurance: assurance, appendices,
  };
  const payload = structuredClone(envelope);
  payload.document_integrity.canonical_payload_digest = '';
  payload.document_integrity.signature = null;
  envelope.document_integrity.canonical_payload_digest = digest(payload);
  const violations = acceptanceViolations(envelope);
  if (violations.length > 0) throw new EvidenceAcceptanceError(violations);
  return envelope;
}
