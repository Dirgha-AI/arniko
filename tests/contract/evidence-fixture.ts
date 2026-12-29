import { addDays, addMonths, buildEvidenceEnvelope, type EvidenceEnvelope, type EvidenceEnvelopeInput, type FindingRecord } from '../../src/report/evidence.js';
export const HASH = (c: string) => `sha256:${c.repeat(64)}`;
export const TARGET = 'repo:dirgha/arniko@3bc64a8';
export const ISSUED = '2026-12-29T05:30:00Z';
export const REPORT = 'rpt_2026_12_29_001';
export const URI = `dirgha://report/${REPORT}/evidence/ev_001`;
export function finding(overrides: Partial<FindingRecord> = {}): FindingRecord {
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
export function validInput(): EvidenceEnvelopeInput {
  return {
    integrity: { report_id: REPORT, issued_at_utc: ISSUED, signer_id: 'dirgha-workstation-01' },
    administration: { title: 'Arniko enterprise evidence report', evidence_owner: 'security-engineering' },
    target: { asset_id: TARGET, included_files: ['src/**'], excluded_files: ['tests/fixtures/**'], excluded_patterns: ['**/*.snap'] },
    assessment: {
      scanner_id: ['opengrep', 'arniko-secrets'], scanner_version: { opengrep: '2.0.0', 'arniko-secrets': '0.3.1' }, ruleset_id: 'arniko-core',
      ruleset_version: '1.5.0', ruleset_digest: HASH('a'), backend_version: 'opengrep 2.0.0', policy_bundle: 'lokahi-policy', policy_revision: 'rev-7',
      policy_signature: 'sig:lokahi:rev-7', coverage: { requested: 2, completed: 2, skipped: 0, failed: 0, complete: true },
      production_evidence_present: false, evidence_gaps: [{ kind: 'production_evidence', declared: true, reason: 'no production runtime evidence supplied' }],
    },
    findings: {
      findings: [finding()],
      control_observations: [{ control_id: 'CRA Annex I Part II(3)', framework: 'eu_cra', status: 'passed', scope: TARGET, tested_item: 'arniko scan --all', evidence_refs: ['ev_001'], reason: 'scan completed' }],
    },
    evidence: {
      evidence: [{
        evidence_id: 'ev_001', reproduce_uri: URI, target_ref: TARGET, artifact_digest: HASH('b'), command: 'arniko scan --all --format json',
        working_directory: '/workspace/arniko', flags: ['--all'], standard_hashes: {}, module_hashes: {}, technical_file_hashes: {},
        evidence_hashes: { 'scan.json': HASH('2') }, observable_test_detail: 'opengrep ran on 12 files', procedure: 'arniko scan', script: null, macro: null,
        scope_check_id: 'scope-1', network_captures: [], object_lists: ['src/**'], diagnostic_output: null, sanitized_log: null, configuration: {},
        rule_deltas: [], input_and_environment: ['node 22.23.5'], time_synchronization: 'UTC', expected_observed_result: 'findings reported',
        reproduction_steps: ['arniko scan --all'], sensitive_evidence_redaction: 'secrets redacted', retention: '10 years', deletion: 'owner-controlled',
        offline_signature_validation: 'verify canonical_payload_digest then signature', deletion_audit_trail: [], build_renderer: null,
        producer_application: 'arniko', producer_version: '0.3.1',
      }],
    },
    vulnerability: {
      vulnerabilities: [{
        vulnerability_id: 'vuln_001', advisory: 'GHSA-xxxx', cve: 'CVE-2026-0001', ghsa: 'GHSA-xxxx', reachability: 'reachable', reachability_evidence: ['ev_001'],
        exploitability: 'unknown', owner_reachability_rationale: null, patch: null, fix_version: '1.2.4', upgrade_state: 'pending', test_state: 'not_run',
        deployment_state: 'not_deployed', backport_policy: null, disclosure_intake: 'security@dirgha.ai', disclosure_contact: 'security@dirgha.ai',
        correction_timeline: '14 days', remediation_timeline: '30 days', acknowledgement_at: null, remediated_at: null, awareness_at: '2026-12-20T00:00:00Z',
        corrective_measure_available_at: '2026-12-21T00:00:00Z', reported_to_authority_at: null, notification_at: null,
        final_update_clock: 'cra_vulnerability_14d_after_corrective_measure', final_update_deadline: addDays('2026-12-21T00:00:00Z', 14),
        notification_status: 'offline_alert_only', signed_notification_id: null, signed_notification_receipt: null, public_advisory: null, csaf: null, vex: null,
      }],
      incidents: [{
        incident_id: 'inc_001', awareness_at: '2026-12-22T00:00:00Z', reported_to_authority_at: '2026-12-23T00:00:00Z', notification_at: '2026-12-23T00:00:00Z',
        final_update_clock: 'cra_severe_incident_1month_after_notification', final_update_deadline: addMonths('2026-12-23T00:00:00Z', 1),
        notification_status: 'submitted', signed_notification_id: 'notif_001', signed_notification_receipt: 'receipt_001', containment: 'isolated',
        isolation: 'network segment', recovery: 'restored', root_cause: 'unpatched dependency', corrective_action: ['upgrade'], effectiveness_check: null,
        reporting_delays: [],
      }],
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
export function validEnvelope(): EvidenceEnvelope {
  return buildEvidenceEnvelope(validInput());
}
