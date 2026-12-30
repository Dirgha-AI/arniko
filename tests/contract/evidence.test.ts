/**
 * `dirgha.evidence/v1`: the thirteen-section envelope, the identity placeholder
 * and the seven acceptance gates. The gates are the ci-fast floor for the
 * report generator: a bad envelope fails here before any projection renders it.
 */
import { readFileSync } from 'node:fs';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';
import { digest } from '../../src/contract/canonical.js';
import {
  ACCEPTANCE_TESTS, EVIDENCE_DISCLAIMER, EVIDENCE_SCHEMA_ID, EVIDENCE_SCHEMA_URI, EVIDENCE_SCHEMA_VERSION, EVIDENCE_SECTIONS,
  VERIFIED_INTERCHANGE_FORMATS, EvidenceAcceptanceError, acceptanceViolations, addDays, addMonths, buildEvidenceEnvelope,
  resolveReproduceUri, type AssuranceBlock, type CraIncidentRecord, type EvidenceEnvelope, type EvidenceEnvelopeInput,
  type EvidenceRecord, type FindingRecord, type VulnerabilityRecord,
} from '../../src/report/evidence.js';
const HASH = (c: string) => `sha256:${c.repeat(64)}`;
const TARGET = 'repo:dirgha/arniko@3bc64a8';
const ISSUED = '2026-12-29T05:30:00Z';
const REPORT = 'rpt_2026_12_29_001';
const URI = `dirgha://report/${REPORT}/evidence/ev_001`;
const schema = JSON.parse(readFileSync(new URL('../../schema/evidence-1.schema.json', import.meta.url), 'utf8'));
const validate = new Ajv2020({ allErrors: true, strict: true, allowUnionTypes: true }).compile(schema);
function finding(overrides: Partial<FindingRecord> = {}): FindingRecord {
  return {
    finding_id: 'fnd_001', stable_fingerprint: 'fp_001', observed_at: ISSUED, framework_mappings: [], control_id: 'CRA Annex I Part I(2)(a)', test_id: 't_001',
    decision_id: 'dec_001', classification: 'finding', category: 'injection', cwe: 'CWE-89', status: 'reachable', severity: 'high', score: 7.5,
    score_scale: 'cvss-3.1', score_version: '3.1', enforcement_decision: 'deny', executed_or_warn_only: 'executed', target: TARGET, evidence: ['ev_001'],
    rule: 'arniko.sql-injection.python', tool: 'opengrep', database: 'rules-1.5.0', description: 'SQL injection', affected_component: 'src/db.ts',
    verification_status: 'verified', unsupported_tests: [], limitations: [], remediation: 'Parameterise the query.', risk_disposition: null, owner: 'platform',
    due_at: '2027-01-05T00:00:00Z', sla_at: null, detection_at: ISSUED, discovered_at: ISSUED, first_seen: ISSUED, last_seen: ISSUED, reopened_at: null,
    changed_at: null, verified_at: null, scanner_resolution: null, executed_at: null, approved_at: null, closed_at: null, exception_id: null,
    reachability: 'reachable', exploitability: 'unknown', execution_proof: null, reproduce_uri: URI, policy_input_status: 'complete', ...overrides,
  };
}
function evidenceRow(): EvidenceRecord {
  return {
    evidence_id: 'ev_001', reproduce_uri: URI, target_ref: TARGET, artifact_digest: HASH('b'), command: 'arniko scan --all --format json',
    working_directory: '/workspace/arniko', flags: ['--all'], standard_hashes: { 'findings-2.schema.json': HASH('1') }, module_hashes: {},
    technical_file_hashes: {}, evidence_hashes: { 'scan.json': HASH('2') }, observable_test_detail: 'opengrep ran on 12 files', procedure: 'arniko scan',
    script: null, macro: null, scope_check_id: 'scope-1', network_captures: [], object_lists: ['src/**'], diagnostic_output: null, sanitized_log: null,
    configuration: { tools: ['opengrep'] }, rule_deltas: [], input_and_environment: ['node 22.23.5'], time_synchronization: 'UTC',
    expected_observed_result: 'findings reported', reproduction_steps: ['arniko scan --all'], sensitive_evidence_redaction: 'secrets redacted',
    retention: '10 years', deletion: 'owner-controlled', offline_signature_validation: 'verify canonical_payload_digest then signature',
    deletion_audit_trail: [], build_renderer: null, producer_application: 'arniko', producer_version: '0.3.1',
  };
}
function vuln(overrides: Partial<VulnerabilityRecord> = {}): VulnerabilityRecord {
  return {
    vulnerability_id: 'vuln_001', advisory: 'GHSA-xxxx', cve: 'CVE-2026-0001', ghsa: 'GHSA-xxxx', reachability: 'reachable', reachability_evidence: ['ev_001'],
    exploitability: 'unknown', owner_reachability_rationale: null, patch: null, fix_version: '1.2.4', upgrade_state: 'pending', test_state: 'not_run',
    deployment_state: 'not_deployed', backport_policy: null, disclosure_intake: 'security@dirgha.ai', disclosure_contact: 'security@dirgha.ai',
    correction_timeline: '14 days', remediation_timeline: '30 days', acknowledgement_at: null, remediated_at: null, awareness_at: '2026-12-20T00:00:00Z',
    corrective_measure_available_at: '2026-12-21T00:00:00Z', reported_to_authority_at: null, notification_at: null,
    final_update_clock: 'cra_vulnerability_14d_after_corrective_measure', final_update_deadline: addDays('2026-12-21T00:00:00Z', 14),
    notification_status: 'offline_alert_only', signed_notification_id: null, signed_notification_receipt: null, public_advisory: null, csaf: null, vex: null,
    ...overrides,
  };
}
function craIncident(overrides: Partial<CraIncidentRecord> = {}): CraIncidentRecord {
  return {
    incident_id: 'inc_001', awareness_at: '2026-12-22T00:00:00Z', reported_to_authority_at: '2026-12-23T00:00:00Z', notification_at: '2026-12-23T00:00:00Z',
    final_update_clock: 'cra_severe_incident_1month_after_notification', final_update_deadline: addMonths('2026-12-23T00:00:00Z', 1),
    notification_status: 'submitted', signed_notification_id: 'notif_001', signed_notification_receipt: 'receipt_001', containment: 'isolated',
    isolation: 'network segment', recovery: 'restored', root_cause: 'unpatched dependency', corrective_action: ['upgrade'], effectiveness_check: null,
    reporting_delays: [], ...overrides,
  };
}
function validInput(): EvidenceEnvelopeInput {
  return {
    integrity: { report_id: REPORT, issued_at_utc: ISSUED, signer_id: 'dirgha-workstation-01' },
    administration: { title: 'Arniko enterprise evidence report', evidence_owner: 'security-engineering' },
    target: { asset_id: TARGET, included_files: ['src/**'], excluded_files: ['tests/fixtures/**'], excluded_patterns: ['**/*.snap'] },
    assessment: {
      scanner_id: ['opengrep', 'arniko-secrets'], scanner_version: { opengrep: '2.0.0', 'arniko-secrets': '0.3.1' }, ruleset_id: 'arniko-core',
      ruleset_version: '1.5.0', ruleset_digest: HASH('a'), backend_version: 'opengrep 2.0.0', policy_bundle: 'lokahi-policy', policy_revision: 'rev-7',
      policy_signature: 'sig:lokahi:rev-7', production_evidence_present: false,
      evidence_gaps: [{ kind: 'production_evidence', declared: true, reason: 'no production runtime evidence supplied' }],
    },
    findings: {
      findings: [finding()],
      control_observations: [{ control_id: 'CRA Annex I Part II(3)', framework: 'eu_cra', status: 'passed', scope: TARGET, tested_item: 'arniko scan --all', evidence_refs: ['ev_001'], reason: 'scan completed' }],
    },
    evidence: { evidence: [evidenceRow()] },
    vulnerability: {
      vulnerabilities: [vuln()], incidents: [craIncident()],
      sbom_notification: { software_publisher: 'Dirgha AI', source: 'arniko sbom', dependency_scope: 'both', latest_sbom_version: '1.6', tool_status: 'completed', notified_at: null, receipt_id: null },
      tool_status: [{ tool_id: 'opengrep', version: '2.0.0', status: 'completed', reason: null }],
    },
    appendices: {
      sbom_reference: { present: true, format: 'cyclonedx-1.6', version: '1.6', digest: HASH('c'), latest_version: '1.6', not_applicable: false },
      declared_gaps: [{ kind: 'production_evidence', declared: true, reason: 'no production runtime evidence supplied' }],
      slsa_verification: { advisory: true, errors: [], tuples: [{ builder_id: 'https://github.com/actions/runner', subject_digest: HASH('d'), dependency_digests: [HASH('e')] }], verified: true, engine_verdict: null },
    },
  };
}
const ASSURANCE_BLOCKS: AssuranceBlock[] = [
  { kind: 'eu_declaration_of_conformity', authority: 'not_authored_by_tool', status: 'not_authored_by_tool', opinion: null, document_reference: null },
  { kind: 'customer_isms_scope_soa', authority: 'customer', status: 'customer_supplied', opinion: null, document_reference: 'isms-scope.pdf' },
  { kind: 'accredited_certification_body_certificate', authority: 'accredited_body', status: 'external_body_supplied', opinion: null, document_reference: null },
  { kind: 'soc_auditor_opinion', authority: 'accredited_body', status: 'external_body_supplied', opinion: null, document_reference: null },
];
function completeInput(): EvidenceEnvelopeInput {
  return {
    ...validInput(), integrity: { ...validInput().integrity, signature: 'ed25519:abc' },
    administration: { ...validInput().administration, review_status: 'complete', report_marker: 'completed' },
    assurance: { blocks: ASSURANCE_BLOCKS, separate_audits: { operational: 'customer operational audit', legal: 'customer legal review', independent: 'accredited independent audit' } },
  };
}
const good = () => buildEvidenceEnvelope(validInput());
const has = (envelope: EvidenceEnvelope, gate: number, code: string) =>
  acceptanceViolations(envelope).some((v) => v.gate === gate && v.code === code);
describe('dirgha.evidence/v1 envelope', () => {
  it('validates against the committed schema and carries all thirteen sections', () => {
    const envelope = good();
    expect(validate(envelope), JSON.stringify(validate.errors)).toBe(true);
    expect(envelope.schema_id).toBe(EVIDENCE_SCHEMA_ID);
    expect(envelope.schema_version).toBe(EVIDENCE_SCHEMA_VERSION);
    expect(schema.$id).toBe(EVIDENCE_SCHEMA_URI);
    expect(EVIDENCE_SECTIONS).toHaveLength(13);
    expect(Object.keys(envelope).filter((key) => (EVIDENCE_SECTIONS as readonly string[]).includes(key))).toEqual([...EVIDENCE_SECTIONS]);
    expect(good().report_administration.disclaimer).toBe(EVIDENCE_DISCLAIMER);
    expect(EVIDENCE_DISCLAIMER).toBe(
      'Dirgha produces cryptographically signed, offline-verifiable technical evidence for your engineering, security, and audit teams. Formal conformity declarations, legal attestations, and third-party certifications remain under the authority of your organization and accredited auditors.',
    );
  });
  it('carries the dirgha-identity placeholder in Section 1 and the identity reference in Section 3', () => {
    const draft = good();
    expect(draft.document_integrity.identity_id).toBeNull();
    expect(draft.document_integrity.posture_attestation_digest).toBeNull();
    expect(draft.document_integrity.avatar_delegation_chain).toEqual([]);
    expect(draft.document_integrity.identity_binding_status).toBe('placeholder');
    expect(draft.entity_role_boundaries.workstation_identity_id).toBeNull();
    const bound = buildEvidenceEnvelope({
      ...validInput(),
      integrity: {
        ...validInput().integrity, identity_id: 'id_workstation_01', posture_attestation_digest: HASH('f'),
        avatar_delegation_chain: [{ identity_id: 'id_workstation_01', avatar_id: 'avatar_scan_01', delegation_digest: HASH('9'), parent_identity_id: null, issued_at_utc: ISSUED, status: 'verified' }],
      },
    });
    expect(bound.document_integrity.identity_binding_status).toBe('attested');
    expect(bound.entity_role_boundaries.workstation_identity_id).toBe('id_workstation_01');
    expect(validate(bound), JSON.stringify(validate.errors)).toBe(true);
  });
  it('declares the verified interchange header sets and the seven acceptance tests', () => {
    expect(good().framework_assessment_configuration.interchange_formats).toEqual([...VERIFIED_INTERCHANGE_FORMATS]);
    expect(good().framework_assessment_configuration.interchange_formats.map((f) => `${f.format}@${f.version}`)).toEqual([
      'sarif@2.1.0', 'cyclonedx@1.6', 'spdx@2.3', 'gitlab_sast@15.0.0',
    ]);
    expect(ACCEPTANCE_TESTS).toEqual([
      'Unknown policy input is a recorded error or `undecided`, never “compliant.” Missing SBOM/production evidence is declared, not silently unscored.',
      'Every reproduce URI resolves to the exact report target; all file exclusions and rule/backend versions can be reconstructed by a third party.',
      'Every CRA vulnerability and incident key is tied to awareness times and the correct final-update clock; an offline alert is not a submitted notification.',
      'Every SBOM notification and tool status keeps software publisher/source/dependency scope and latest SBOM version clear. No free text is promoted to a severity enum.',
      'Every `passed/failed/control status` has an independently defined scope, tested item and evidence. `none` is not passed, zero findings not compliance, warnings and skipped not failures, and taint reachability is not exploitability.',
      'Advisory SLSA verification preserves errors and tuples. Builder identity, subjects and dependencies fail closed appropriately. An engine attaches **no engine verdict**.',
      'A `complete` advisory review means contract-faithful evidence leads, not all possible controls automatically passing; an operational, legal or independent audit remains separately named.',
    ]);
  });
  it('carries the remaining outline fields with null or empty defaults', () => {
    const draft = good();
    expect(validate(draft), JSON.stringify(validate.errors)).toBe(true);
    expect(draft.entity_role_boundaries.component_type).toBeNull();
    expect(draft.entity_role_boundaries.component_boundary).toBeNull();
    expect(draft.entity_role_boundaries.trust_interfaces).toEqual([]);
    expect(draft.entity_role_boundaries.intended_operational_environment).toBe('');
    expect(draft.entity_role_boundaries.associated_risks).toEqual([]);
    expect(draft.entity_role_boundaries.manufacturer_contact).toBeNull();
    expect(draft.entity_role_boundaries.importer_distributor).toBeNull();
    expect(draft.target_execution_scope.asset_path).toBeNull();
    expect(draft.target_execution_scope.asset_inode).toBeNull();
    expect(draft.target_execution_scope.exclusion_mtimes).toEqual([]);
    expect(draft.framework_assessment_configuration.build_policy).toBeNull();
    expect(draft.framework_assessment_configuration.signature_policy).toBeNull();
    expect(draft.framework_assessment_configuration.typosquat_policy).toBeNull();
    expect(draft.framework_assessment_configuration.hash_pinning).toBeNull();
    expect(draft.framework_assessment_configuration.external_dependency_pins).toEqual([]);
    expect(draft.framework_assessment_configuration.mcp_rule_ids).toEqual([]);
    expect(draft.vulnerability_remediation_disclosure.operational_readiness).toBeNull();
    expect(draft.vulnerability_remediation_disclosure.coordinated_disclosure_details).toEqual([]);
  });
  it('accepts the outline fields when supplied and keeps them in the canonical digest', () => {
    const base = validInput();
    const input: EvidenceEnvelopeInput = {
      ...base,
      entity: {
        ...base.entity, component_type: 'host_device', component_boundary: 'PLC firmware', trust_interfaces: ['eth0'],
        intended_operational_environment: 'OT cell', associated_risks: ['network exposure'], manufacturer_contact: 'security@example.test',
        importer_distributor: 'EU importer',
      },
      target: { ...base.target, asset_path: '/srv/app', asset_inode: '12345', exclusion_mtimes: [{ kind: 'patterns', mtime: ISSUED }] },
      assessment: {
        ...base.assessment, build_policy: 'reproducible', signature_policy: 'required', typosquat_policy: 'deny', hash_pinning: 'required',
        external_dependency_pins: [{ name: 'openssl', pin: '3.0.15' }], mcp_rule_ids: ['MCP-RULE-1'],
      },
      vulnerability: { ...base.vulnerability, operational_readiness: 'intake ready', coordinated_disclosure_details: ['policy v2'] },
    };
    const supplied = buildEvidenceEnvelope(input);
    expect(validate(supplied), JSON.stringify(validate.errors)).toBe(true);
    expect(supplied.entity_role_boundaries.component_type).toBe('host_device');
    expect(supplied.entity_role_boundaries.trust_interfaces).toEqual(['eth0']);
    expect(supplied.entity_role_boundaries.importer_distributor).toBe('EU importer');
    expect(supplied.target_execution_scope.asset_inode).toBe('12345');
    expect(supplied.target_execution_scope.exclusion_mtimes).toEqual([{ kind: 'patterns', mtime: ISSUED }]);
    expect(supplied.framework_assessment_configuration.build_policy).toBe('reproducible');
    expect(supplied.framework_assessment_configuration.external_dependency_pins).toEqual([{ name: 'openssl', pin: '3.0.15' }]);
    expect(supplied.framework_assessment_configuration.mcp_rule_ids).toEqual(['MCP-RULE-1']);
    expect(supplied.vulnerability_remediation_disclosure.operational_readiness).toBe('intake ready');
    expect(supplied.vulnerability_remediation_disclosure.coordinated_disclosure_details).toEqual(['policy v2']);
    expect(buildEvidenceEnvelope(input).document_integrity.canonical_payload_digest).toBe(supplied.document_integrity.canonical_payload_digest);
    expect(supplied.document_integrity.canonical_payload_digest).not.toBe(good().document_integrity.canonical_payload_digest);
    expect(validate({ ...supplied, entity_role_boundaries: { ...supplied.entity_role_boundaries, component_type: 'plc' } })).toBe(false);
    expect(validate({ ...supplied, target_execution_scope: { ...supplied.target_execution_scope, exclusion_mtimes: [{ kind: '', mtime: ISSUED }] } })).toBe(false);
    expect(validate({ ...supplied, target_execution_scope: { ...supplied.target_execution_scope, exclusion_mtimes: [{ kind: 'patterns', mtime: 'not-a-time' }] } })).toBe(false);
    expect(validate({ ...supplied, framework_assessment_configuration: { ...supplied.framework_assessment_configuration, external_dependency_pins: [{ name: 'openssl', pin: '' }] } })).toBe(false);
  });
  it('is deterministic, recomputes the digest and resolves every reproduce URI', () => {
    const first = good();
    expect(JSON.stringify(first)).toBe(JSON.stringify(good()));
    const payload = structuredClone(first);
    payload.document_integrity.canonical_payload_digest = '';
    payload.document_integrity.signature = null;
    expect(first.document_integrity.canonical_payload_digest).toBe(digest(payload));
    expect(resolveReproduceUri(first, URI)?.evidence_id).toBe('ev_001');
    expect(resolveReproduceUri(first, 'dirgha://report/other/evidence/ev_001')).toBeNull();
    expect(resolveReproduceUri(first, `dirgha://report/${REPORT}/evidence/missing`)).toBeNull();
  });
});
const GATE_CASES: Array<{ gate: number; code: string; mutate: (envelope: EvidenceEnvelope) => void }> = [
  { gate: 1, code: 'policy_input_not_undecided', mutate: (e) => { const f = e.findings_control_observations.findings[0]!; f.policy_input_status = 'missing'; f.enforcement_decision = 'allow'; } },
  { gate: 1, code: 'production_gap_undeclared', mutate: (e) => { e.appendices.declared_gaps = []; e.framework_assessment_configuration.evidence_gaps = []; } },
  { gate: 2, code: 'reproduce_uri_unresolved', mutate: (e) => { e.evidence_reproducibility.evidence[0]!.reproduce_uri = `dirgha://report/${REPORT}/evidence/missing`; } },
  { gate: 2, code: 'reproduce_target_mismatch', mutate: (e) => { e.evidence_reproducibility.evidence[0]!.target_ref = 'repo:other@0000000'; } },
  { gate: 2, code: 'reproduce_uri_unresolved', mutate: (e) => { e.findings_control_observations.findings[0]!.reproduce_uri = 'dirgha://report/other/evidence/ev_001'; } },
  { gate: 2, code: 'reproduce_target_mismatch', mutate: (e) => { e.findings_control_observations.findings[0]!.target = 'repo:other@0000000'; } },
  { gate: 2, code: 'reproduce_uri_unresolved', mutate: (e) => { e.evidence_reproducibility.evidence.push({ ...e.evidence_reproducibility.evidence[0]! }); } },
  { gate: 2, code: 'version_missing', mutate: (e) => { e.framework_assessment_configuration.backend_version = null; } },
  { gate: 3, code: 'cra_final_update_clock_wrong', mutate: (e) => { e.vulnerability_remediation_disclosure.vulnerabilities[0]!.final_update_deadline = '2027-01-01T00:00:00Z'; } },
  { gate: 3, code: 'cra_clock_unknown', mutate: (e) => { const v = e.vulnerability_remediation_disclosure.vulnerabilities[0]!; v.final_update_clock = 'cra_severe_incident_1month_after_notification'; v.final_update_deadline = null; } },
  { gate: 3, code: 'cra_clock_anchor_missing', mutate: (e) => { const v = e.vulnerability_remediation_disclosure.vulnerabilities[0]!; v.corrective_measure_available_at = null; v.final_update_deadline = null; } },
  { gate: 3, code: 'cra_clock_anchor_missing', mutate: (e) => { const i = e.vulnerability_remediation_disclosure.incidents[0]!; i.notification_at = null; i.final_update_deadline = null; } },
  { gate: 3, code: 'offline_alert_counted_as_submitted', mutate: (e) => { e.vulnerability_remediation_disclosure.vulnerabilities[0]!.signed_notification_receipt = 'receipt_forged'; } },
  { gate: 3, code: 'cra_awareness_missing', mutate: (e) => { e.vulnerability_remediation_disclosure.incidents[0]!.awareness_at = null; } },
  { gate: 4, code: 'severity_not_enum', mutate: (e) => { (e.findings_control_observations.findings[0] as unknown as { severity: string }).severity = 'urgent'; } },
  { gate: 4, code: 'sbom_notification_scope_missing', mutate: (e) => { e.vulnerability_remediation_disclosure.sbom_notification!.software_publisher = ''; } },
  { gate: 4, code: 'sbom_latest_version_mismatch', mutate: (e) => { e.vulnerability_remediation_disclosure.sbom_notification!.latest_sbom_version = '1.5'; } },
  { gate: 5, code: 'control_status_without_evidence', mutate: (e) => { e.findings_control_observations.control_observations[0]!.evidence_refs = []; } },
  { gate: 5, code: 'control_status_without_evidence', mutate: (e) => { e.findings_control_observations.control_observations[0]!.evidence_refs = ['does-not-exist']; } },
  { gate: 5, code: 'control_summary_mismatch', mutate: (e) => { e.findings_control_observations.control_observations[0]!.status = 'none'; e.framework_assessment_configuration.control_status = { ...e.framework_assessment_configuration.control_status, passed: 1, none: 0 }; } },
  { gate: 5, code: 'reachability_is_not_exploitability', mutate: (e) => { e.findings_control_observations.findings[0]!.exploitability = 'exploitable'; } },
  { gate: 5, code: 'reachability_is_not_exploitability', mutate: (e) => { const f = e.findings_control_observations.findings[0]!; f.status = 'exploitable'; f.exploitability = 'exploitable'; f.executed_or_warn_only = 'not_executed'; f.execution_proof = 'unexecuted-proof'; } },
  { gate: 6, code: 'slsa_errors_ignored', mutate: (e) => { e.appendices.slsa_verification.errors = ['incompleteMaterials: true']; } },
  { gate: 6, code: 'slsa_failed_open', mutate: (e) => { e.appendices.slsa_verification.tuples[0]!.builder_id = null; } },
  { gate: 6, code: 'slsa_failed_open', mutate: (e) => { e.appendices.slsa_verification.tuples = []; } },
  { gate: 6, code: 'slsa_failed_open', mutate: (e) => { e.appendices.slsa_verification.tuples[0]!.builder_id = '   '; } },
  { gate: 6, code: 'slsa_failed_open', mutate: (e) => { e.appendices.slsa_verification.tuples[0]!.subject_digest = '  '; } },
  { gate: 6, code: 'slsa_failed_open', mutate: (e) => { e.appendices.slsa_verification.tuples[0]!.dependency_digests = ['']; } },
  { gate: 6, code: 'engine_verdict_attached', mutate: (e) => { (e.appendices.slsa_verification as unknown as { engine_verdict: string }).engine_verdict = 'pass'; } },
  { gate: 7, code: 'identity_attested_without_evidence', mutate: (e) => { e.document_integrity.identity_binding_status = 'attested'; } },
];
describe('the seven acceptance gates', () => {
  it('passes a contract-faithful envelope and fails each gate on the shape it exists for', () => {
    expect(acceptanceViolations(good())).toEqual([]);
    for (const testCase of GATE_CASES) {
      const envelope = good();
      testCase.mutate(envelope);
      expect(has(envelope, testCase.gate, testCase.code), `gate ${testCase.gate} ${testCase.code}`).toBe(true);
    }
  });
  it('refuses to build an envelope that fails a gate', () => {
    expect(() => buildEvidenceEnvelope({
      ...validInput(), findings: { findings: [finding({ policy_input_status: 'missing', enforcement_decision: 'allow' })] },
    })).toThrow(EvidenceAcceptanceError);
    expect(() => buildEvidenceEnvelope({ ...completeInput(), integrity: { ...validInput().integrity, signature: null } })).toThrow(EvidenceAcceptanceError);
    expect(() => buildEvidenceEnvelope({ ...validInput(), integrity: { ...validInput().integrity, identity_binding_status: 'attested' } })).toThrow(EvidenceAcceptanceError);
    expect(() => buildEvidenceEnvelope({ ...validInput(), integrity: { ...validInput().integrity, identity_binding_status: 'placeholder', identity_id: 'id_workstation_01', posture_attestation_digest: HASH('f') } })).toThrow(EvidenceAcceptanceError);
    expect(validate({ ...good(), appendices: { ...good().appendices, slsa_verification: { ...good().appendices.slsa_verification, tuples: [{ builder_id: 'https://b', subject_digest: HASH('d'), dependency_digests: [''] }] } } })).toBe(false);
    expect(() => buildEvidenceEnvelope({ ...validInput(), target: { ...validInput().target, excluded_files: [], excluded_patterns: [] } })).not.toThrow();
  });
  it('gate 7: complete means contract-faithful evidence, not tool-authored assurance or auto-passed controls', () => {
    const complete = buildEvidenceEnvelope(completeInput());
    expect(validate(complete), JSON.stringify(validate.errors)).toBe(true);
    expect(acceptanceViolations(complete)).toEqual([]);
    const missingBlock = structuredClone(complete);
    missingBlock.independent_assurance.blocks.pop();
    expect(has(missingBlock, 7, 'assurance_block_missing')).toBe(true);
    const toolOpinion = structuredClone(complete);
    (toolOpinion.independent_assurance.blocks[0] as unknown as { opinion: string }).opinion = 'PASS';
    expect(has(toolOpinion, 7, 'tool_authored_assurance_opinion')).toBe(true);
    const noSignature = structuredClone(complete);
    noSignature.document_integrity.signature = null;
    expect(has(noSignature, 7, 'complete_without_signature')).toBe(true);
  });
});
