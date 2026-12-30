/**
 * The EU CRA, IEC 62443-4-2 and NIS2 projections and the Executive 360 dossier
 * are deterministic views over one `dirgha.evidence/v1` envelope. They add no
 * facts, never call a control compliant, and keep warnings and skipped apart
 * from failures.
 */
import { describe, expect, it } from 'vitest';
import { EVIDENCE_DISCLAIMER, EvidenceAcceptanceError, addDays, addMonths, buildEvidenceEnvelope } from '../../src/report/evidence.js';
import { renderExecutive360 } from '../../src/report/executive360.js';
import { PROJECTION_FRAMEWORKS, PROJECTION_STATUSES, projectFramework, projectFrameworks } from '../../src/report/projections.js';
import { IEC_62443_4_2_MATRIX, NIS2_MATRIX } from '../../src/report/matrices.js';
import { REPORT, TARGET, validEnvelope, validInput } from './evidence-fixture.js';
const EXPECTED_IEC_IDS = [
  '62443-4-1 SVV-1',
  ...Array.from({ length: 14 }, (_, i) => `62443-4-2 CR 1.${i + 1}`),
  ...Array.from({ length: 13 }, (_, i) => `62443-4-2 CR 2.${i + 1}`),
  ...Array.from({ length: 14 }, (_, i) => `62443-4-2 CR 3.${i + 1}`),
  ...Array.from({ length: 3 }, (_, i) => `62443-4-2 CR 4.${i + 1}`),
  ...Array.from({ length: 4 }, (_, i) => `62443-4-2 CR 5.${i + 1}`),
  ...Array.from({ length: 2 }, (_, i) => `62443-4-2 CR 6.${i + 1}`),
  ...Array.from({ length: 8 }, (_, i) => `62443-4-2 CR 7.${i + 1}`),
];
const EXPECTED_IEC_TITLES: Record<string, string> = {
  '62443-4-1 SVV-1': 'Security requirements testing (62443-4-1 clause 9)',
  '62443-4-2 CR 1.1': 'Human user identification and authentication',
  '62443-4-2 CR 1.2': 'Software process and device identification and authentication',
  '62443-4-2 CR 1.3': 'Account management',
  '62443-4-2 CR 1.4': 'Identifier management',
  '62443-4-2 CR 1.5': 'Authenticator management',
  '62443-4-2 CR 1.6': 'Wireless access management',
  '62443-4-2 CR 1.7': 'Strength of password-based authentication',
  '62443-4-2 CR 1.8': 'Public key infrastructure certificates',
  '62443-4-2 CR 1.9': 'Strength of public key-based authentication',
  '62443-4-2 CR 1.10': 'Authenticator feedback',
  '62443-4-2 CR 1.11': 'Unsuccessful login attempts',
  '62443-4-2 CR 1.12': 'System use notification',
  '62443-4-2 CR 1.13': 'Access via untrusted networks',
  '62443-4-2 CR 1.14': 'Strength of symmetric key-based authentication',
  '62443-4-2 CR 2.1': 'Authorization enforcement',
  '62443-4-2 CR 2.2': 'Wireless use control',
  '62443-4-2 CR 2.3': 'Use control for portable and mobile devices',
  '62443-4-2 CR 2.4': 'Mobile code',
  '62443-4-2 CR 2.5': 'Session lock',
  '62443-4-2 CR 2.6': 'Remote session termination',
  '62443-4-2 CR 2.7': 'Concurrent session control',
  '62443-4-2 CR 2.8': 'Auditable events',
  '62443-4-2 CR 2.9': 'Audit storage capacity',
  '62443-4-2 CR 2.10': 'Response to audit processing failures',
  '62443-4-2 CR 2.11': 'Timestamps',
  '62443-4-2 CR 2.12': 'Non-repudiation',
  '62443-4-2 CR 2.13': 'Use of physical diagnostic and test interfaces',
  '62443-4-2 CR 3.1': 'Communication integrity',
  '62443-4-2 CR 3.2': 'Protection from malicious code',
  '62443-4-2 CR 3.3': 'Security functionality verification',
  '62443-4-2 CR 3.4': 'Software and information integrity',
  '62443-4-2 CR 3.5': 'Input validation',
  '62443-4-2 CR 3.6': 'Deterministic output',
  '62443-4-2 CR 3.7': 'Error handling',
  '62443-4-2 CR 3.8': 'Session integrity',
  '62443-4-2 CR 3.9': 'Protection of audit information',
  '62443-4-2 CR 3.10': 'Support for updates',
  '62443-4-2 CR 3.11': 'Physical tamper resistance and detection',
  '62443-4-2 CR 3.12': 'Provisioning product supplier roots of trust',
  '62443-4-2 CR 3.13': 'Provisioning asset owner roots of trust',
  '62443-4-2 CR 3.14': 'Integrity of the boot process',
  '62443-4-2 CR 4.1': 'Information confidentiality',
  '62443-4-2 CR 4.2': 'Information persistence',
  '62443-4-2 CR 4.3': 'Use of cryptography',
  '62443-4-2 CR 5.1': 'Network segmentation',
  '62443-4-2 CR 5.2': 'Zone boundary protection',
  '62443-4-2 CR 5.3': 'General-purpose person-to-person communication restrictions',
  '62443-4-2 CR 5.4': 'Application partitioning',
  '62443-4-2 CR 6.1': 'Audit log accessibility',
  '62443-4-2 CR 6.2': 'Continuous monitoring',
  '62443-4-2 CR 7.1': 'Denial of service protection',
  '62443-4-2 CR 7.2': 'Resource management',
  '62443-4-2 CR 7.3': 'Control system backup',
  '62443-4-2 CR 7.4': 'Control system recovery and reconstitution',
  '62443-4-2 CR 7.5': 'Emergency power',
  '62443-4-2 CR 7.6': 'Network and security configuration settings',
  '62443-4-2 CR 7.7': 'Least functionality',
  '62443-4-2 CR 7.8': 'Control system component inventory',
};
const EXPECTED_NIS2_TITLES: Record<string, string> = {
  'Art.21(2)(a)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(a) (policies on risk analysis and information system security)',
  'Art.21(2)(b)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(b) (incident handling)',
  'Art.21(2)(c)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(c) (business continuity, such as backup management and disaster recovery, and crisis management)',
  'Art.21(2)(d)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(d) (supply chain security, including security-related aspects concerning the relationships between each entity and its direct suppliers or service providers)',
  'Art.21(2)(e)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(e) (security in network and information systems acquisition, development and maintenance, including vulnerability handling and disclosure)',
  'Art.21(2)(f)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(f) (policies and procedures to assess the effectiveness of cybersecurity risk-management measures)',
  'Art.21(2)(g)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(g) (basic cyber hygiene practices and cybersecurity training)',
  'Art.21(2)(h)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(h) (policies and procedures regarding the use of cryptography and, where appropriate, encryption)',
  'Art.21(2)(i)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(i) (human resources security, access control policies and asset management)',
  'Art.21(2)(j)': 'NIS2 Directive (EU) 2022/2555 Art 21(2)(j) (the use of multi-factor authentication or continuous authentication solutions, secured voice, video and text communications and secured emergency communication systems within the entity, where appropriate)',
  'Art.21(3)': 'NIS2 Directive (EU) 2022/2555 Art 21(3) (entities take into account the vulnerabilities specific to each direct supplier and service provider and the overall quality of products and cybersecurity practices of their suppliers and service providers, including their secure development procedures, and the results of the coordinated security risk assessments of critical supply chains under Article 22(1))',
  'Art.23(1)': 'NIS2 Directive (EU) 2022/2555 Art 23(1) (notify, without undue delay, the CSIRT or competent authority of any incident that has a significant impact on the provision of their services)',
  'Art.23(4)(a)': 'NIS2 Directive (EU) 2022/2555 Art 23(4)(a) (without undue delay and in any event within 24 hours of becoming aware of the significant incident, an early warning)',
  'Art.23(4)(b)': 'NIS2 Directive (EU) 2022/2555 Art 23(4)(b) (without undue delay and in any event within 72 hours of becoming aware of the significant incident, an incident notification)',
  'Art.23(4)(c)': 'NIS2 Directive (EU) 2022/2555 Art 23(4)(c) (upon the request of the CSIRT or competent authority, an intermediate report on relevant status updates)',
  'Art.23(4)(d)': 'NIS2 Directive (EU) 2022/2555 Art 23(4)(d) (a final report not later than one month after the submission of the incident notification under point (b))',
  'Art.23(4)(e)': 'NIS2 Directive (EU) 2022/2555 Art 23(4)(e) (in the event of an ongoing incident at the time of the submission of the final report referred to in point (d), a progress report at that time and a final report within one month of their handling of the incident)',
};
describe('framework projections', () => {
  it('ships EU CRA, IEC 62443-4-2 and NIS2 in order, each sourced from the envelope', () => {
    const envelope = validEnvelope();
    const projections = projectFrameworks(envelope);
    expect(projections.map((p) => p.framework)).toEqual([...PROJECTION_FRAMEWORKS]);
    for (const projection of projections) {
      expect(projection.source_schema).toBe('dirgha.evidence/v1');
      expect(projection.source_report_id).toBe(REPORT);
      expect(projection.source_payload_digest).toBe(envelope.document_integrity.canonical_payload_digest);
      expect(projection.disclaimer).toBe(EVIDENCE_DISCLAIMER);
      expect(projection.controls.length).toBeGreaterThan(0);
      for (const control of projection.controls) {
        expect(PROJECTION_STATUSES).toContain(control.status);
        expect(control.scope.length).toBeGreaterThan(0);
        expect(control.tested_item.length).toBeGreaterThan(0);
        expect(control.framework.length).toBeGreaterThan(0);
        expect(control.reason.length).toBeGreaterThan(0);
      }
      const total = Object.values(projection.summary).reduce((sum, n) => sum + n, 0);
      expect(total).toBe(projection.controls.length);
    }
  });
  it('is deterministic and leaves the envelope untouched', () => {
    const envelope = validEnvelope();
    const before = JSON.stringify(envelope);
    expect(JSON.stringify(projectFrameworks(envelope))).toBe(JSON.stringify(projectFrameworks(envelope)));
    expect(JSON.stringify(envelope)).toBe(before);
  });
  it('EU CRA: process clauses are not evidenced, the open finding is finding_open, the SBOM is evidenced, clocks carry awareness', () => {
    const envelope = validEnvelope();
    const projection = projectFramework(envelope, 'eu_cra');
    const byId = new Map(projection.controls.map((c) => [c.control_id, c]));
    expect(byId.get('CRA Art. 14(2)(c)')?.status).toBe('not_evidenced');
    expect(byId.get('CRA Art. 14(2)(c)')?.evidence_refs).toEqual([]);
    expect(byId.get('CRA Annex I Part I(2)(a)')?.status).toBe('finding_open');
    expect(byId.get('CRA Annex I Part I(2)(a)')?.findings).toEqual(['fnd_001']);
    expect(byId.get('CRA Annex I Part I(2)(a)')?.evidence_refs).toEqual(['ev_001']);
    expect(byId.get('CRA Annex I Part I(2)(a)')?.tested_item).toContain('opengrep@2.0.0');
    expect(byId.get('CRA Annex I Part II(1)')?.status).toBe('evidenced');
    expect(byId.get('CRA Annex I Part II(3)')?.status).toBe('evidenced');
    expect(byId.get('CRA Annex I Part II(3)')?.tested_item).toBe('arniko scan --all');
    expect(byId.get('CRA Annex I Part II(3)')?.framework).toBe('eu_cra');
    expect(projection.overlay).toContain('EU CRA reporting clocks');
    expect(projection.clocks).toHaveLength(2);
    const vuln = projection.clocks.find((row) => row.kind === 'vulnerability');
    expect(vuln?.awareness_at).toBe('2026-12-20T00:00:00Z');
    expect(vuln?.early_warning_deadline).toBe(addDays('2026-12-20T00:00:00Z', 1));
    expect(vuln?.notification_deadline).toBe(addDays('2026-12-20T00:00:00Z', 3));
    expect(vuln?.corrective_measure_available_at).toBe('2026-12-21T00:00:00Z');
    expect(vuln?.final_update_clock).toBe('cra_vulnerability_14d_after_corrective_measure');
    expect(vuln?.final_update_deadline).toBe(addDays('2026-12-21T00:00:00Z', 14));
    expect(vuln?.submitted).toBe(false);
    const incident = projection.clocks.find((row) => row.kind === 'incident');
    expect(incident?.early_warning_deadline).toBe(addDays('2026-12-22T00:00:00Z', 1));
    expect(incident?.notification_deadline).toBe(addDays('2026-12-22T00:00:00Z', 3));
    expect(incident?.notification_at).toBe('2026-12-23T00:00:00Z');
    expect(incident?.reported_to_authority_at).toBe('2026-12-23T00:00:00Z');
    expect(incident?.final_update_clock).toBe('cra_severe_incident_1month_after_notification');
    expect(incident?.final_update_deadline).toBe(addMonths('2026-12-23T00:00:00Z', 1));
    expect(incident?.submitted).toBe(true);
  });
  it('keeps per-control provenance from the observations and findings that support each status', () => {
    const envelope = validEnvelope();
    const row = envelope.evidence_reproducibility.evidence[0]!;
    envelope.evidence_reproducibility.evidence.push({ ...row, evidence_id: 'ev_002', reproduce_uri: `dirgha://report/${REPORT}/evidence/ev_002` });
    envelope.findings_control_observations.control_observations.push({
      control_id: 'CRA Annex I Part I(2)(d)', framework: 'eu_cra', status: 'warning', scope: 'auth-subsystem', tested_item: 'auth unit test',
      evidence_refs: ['ev_002'], reason: 'warn only',
    });
    const byId = new Map(projectFramework(envelope, 'eu_cra').controls.map((c) => [c.control_id, c]));
    const control = byId.get('CRA Annex I Part I(2)(d)');
    expect(control?.status).toBe('warning');
    expect(control?.scope).toBe('auth-subsystem');
    expect(control?.tested_item).toBe('auth unit test');
    expect(control?.framework).toBe('eu_cra');
    expect(control?.evidence_refs).toEqual(['ev_002']);
    expect(byId.get('CRA Annex I Part I(2)(a)')?.evidence_refs).toEqual(['ev_001']);
  });
  it('fails closed when coverage counts do not match a complete flag', () => {
    const envelope = validEnvelope();
    envelope.framework_assessment_configuration.coverage = { requested: 2, completed: 1, skipped: 1, failed: 0, complete: true };
    envelope.findings_control_observations.findings[0]!.status = 'unreachable';
    const byId = new Map(projectFramework(envelope, 'eu_cra').controls.map((c) => [c.control_id, c]));
    expect(byId.get('CRA Annex I Part II(3)')?.status).toBe('not_evidenced');
    expect(byId.get('CRA Annex I Part I(2)(a)')?.status).toBe('not_evidenced');
    const consistent = validEnvelope();
    consistent.findings_control_observations.findings[0]!.status = 'unreachable';
    expect(projectFramework(consistent, 'eu_cra').controls.find((c) => c.control_id === 'CRA Annex I Part I(2)(a)')?.status).toBe('evidenced');
  });
  it('selects observations by projection framework and recognizes framework aliases', () => {
    const envelope = validEnvelope();
    envelope.findings_control_observations.control_observations.push({ control_id: 'Art.21(2)(a)', framework: 'eu_cra', status: 'passed', scope: TARGET, tested_item: 'wrong framework', evidence_refs: ['ev_001'], reason: 'not nis2' });
    const nis2 = projectFramework(envelope, 'nis2').controls.find((c) => c.control_id === 'Art.21(2)(a)');
    expect(nis2?.status).toBe('not_evidenced');
    expect(nis2?.framework).toBe('nis2');
    const withNis2 = validEnvelope();
    withNis2.findings_control_observations.control_observations.push({ control_id: 'Art.21(2)(a)', framework: 'nis2', status: 'passed', scope: TARGET, tested_item: 'nis2 config check', evidence_refs: ['ev_001'], reason: 'passed' });
    const nis2Passed = projectFramework(withNis2, 'nis2').controls.find((c) => c.control_id === 'Art.21(2)(a)');
    expect(nis2Passed?.status).toBe('evidenced');
    expect(nis2Passed?.tested_item).toBe('nis2 config check');
    const alias = validEnvelope();
    alias.findings_control_observations.control_observations.push({ control_id: 'CRA Annex I Part I(2)(d)', framework: 'cra', status: 'warning', scope: TARGET, tested_item: 'cra alias check', evidence_refs: ['ev_001'], reason: 'warn' });
    const cra = projectFramework(alias, 'eu_cra').controls.find((c) => c.control_id === 'CRA Annex I Part I(2)(d)');
    expect(cra?.status).toBe('warning');
    expect(cra?.framework).toBe('cra');
  });
  it('rejects invalid calendar timestamps at gate 3 and never throws in the clock projection', () => {
    const badAwareness = validInput();
    badAwareness.vulnerability = { ...badAwareness.vulnerability, vulnerabilities: [{ ...badAwareness.vulnerability!.vulnerabilities![0]!, awareness_at: '2026-99-99T99:99:99Z', final_update_clock: 'none', final_update_deadline: null }] };
    expect(() => buildEvidenceEnvelope(badAwareness)).toThrow(EvidenceAcceptanceError);
    const badAnchor = validInput();
    badAnchor.vulnerability = { ...badAnchor.vulnerability, vulnerabilities: [{ ...badAnchor.vulnerability!.vulnerabilities![0]!, corrective_measure_available_at: '2026-02-30T00:00:00Z' }] };
    expect(() => buildEvidenceEnvelope(badAnchor)).toThrow(EvidenceAcceptanceError);
    const badIncident = validInput();
    badIncident.vulnerability = { ...badIncident.vulnerability, incidents: [{ ...badIncident.vulnerability!.incidents![0]!, notification_at: '2026-13-01T00:00:00Z' }] };
    expect(() => buildEvidenceEnvelope(badIncident)).toThrow(EvidenceAcceptanceError);
    const envelope = validEnvelope();
    envelope.vulnerability_remediation_disclosure.vulnerabilities[0]!.awareness_at = '2026-99-99T99:99:99Z';
    expect(projectFramework(envelope, 'eu_cra').clocks[0]?.early_warning_deadline).toBeNull();
  });
  it('IEC 62443-4-2: an injection finding maps to CR 3.5 and the SBOM requirement fails closed without an SBOM', () => {
    const envelope = validEnvelope();
    const projection = projectFramework(envelope, 'iec_62443_4_2');
    const byId = new Map(projection.controls.map((c) => [c.control_id, c]));
    expect(byId.get('62443-4-2 CR 3.5')?.status).toBe('finding_open');
    expect(byId.get('62443-4-2 CR 3.5')?.findings).toEqual(['fnd_001']);
    expect(byId.get('62443-4-2 CR 7.8')?.status).not.toBe('evidenced');
    const noSbom = validEnvelope();
    noSbom.appendices.sbom_reference.present = false;
    expect(projectFramework(noSbom, 'iec_62443_4_2').controls.find((c) => c.control_id === '62443-4-2 CR 7.8')?.status).toBe('not_evidenced');
  });
  it('IEC 62443-4-2: lists every one of the 58 base CRs plus 62443-4-1 SVV-1 with the literal titles, once each', () => {
    expect(EXPECTED_IEC_IDS).toHaveLength(59);
    expect(IEC_62443_4_2_MATRIX.map((entry) => entry.id)).toEqual(EXPECTED_IEC_IDS);
    for (const entry of IEC_62443_4_2_MATRIX) expect(entry.title).toBe(EXPECTED_IEC_TITLES[entry.id]);
    const projection = projectFramework(validEnvelope(), 'iec_62443_4_2');
    const ids = projection.controls.map((control) => control.control_id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toEqual(EXPECTED_IEC_IDS);
    for (const control of projection.controls) expect(control.title).toBe(EXPECTED_IEC_TITLES[control.control_id]);
    const byId = new Map(projection.controls.map((control) => [control.control_id, control]));
    expect(byId.get('62443-4-2 CR 2.13')?.title).toBe('Use of physical diagnostic and test interfaces');
    expect(byId.get('62443-4-2 CR 3.10')?.title).toBe('Support for updates');
    expect(byId.get('62443-4-2 CR 3.14')?.title).toBe('Integrity of the boot process');
    expect(byId.get('62443-4-2 CR 5.3')?.title).toBe('General-purpose person-to-person communication restrictions');
    expect(byId.get('62443-4-2 CR 6.2')?.status).toBe('not_evidenced');
    expect(byId.get('62443-4-2 CR 3.10')?.status).toBe('not_evidenced');
    expect(byId.get('62443-4-1 SVV-1')?.source).toBe('https://webstore.iec.ch/en/publication/33615');
  });
  it('IEC 62443-4-2: a new CR is evidenced only by a framework-scoped observation or explicit mapping', () => {
    const observed = validEnvelope();
    observed.findings_control_observations.control_observations.push({
      control_id: '62443-4-2 CR 3.10', framework: 'iec_62443_4_2', status: 'passed', scope: 'update client', tested_item: 'signature check',
      evidence_refs: ['ev_001'], reason: 'update signature verified',
    });
    const evidenced = projectFramework(observed, 'iec_62443_4_2').controls.find((control) => control.control_id === '62443-4-2 CR 3.10');
    expect(evidenced?.status).toBe('evidenced');
    expect(evidenced?.scope).toBe('update client');
    expect(evidenced?.tested_item).toBe('signature check');
    const aliasObserved = validEnvelope();
    aliasObserved.findings_control_observations.control_observations.push({
      control_id: '62443-4-2 CR 3.10', framework: 'iec62443', status: 'passed', scope: 'update client', tested_item: 'alias check',
      evidence_refs: ['ev_001'], reason: 'alias observation accepted',
    });
    expect(projectFramework(aliasObserved, 'iec_62443_4_2').controls.find((control) => control.control_id === '62443-4-2 CR 3.10')?.status).toBe('evidenced');
    const mapped = validEnvelope();
    mapped.findings_control_observations.findings.push({
      ...mapped.findings_control_observations.findings[0]!, finding_id: 'fnd_002',
      framework_mappings: [{ framework: 'iec62443', control_id: '62443-4-2 CR 3.14' }],
    });
    const open = projectFramework(mapped, 'iec_62443_4_2').controls.find((control) => control.control_id === '62443-4-2 CR 3.14');
    expect(open?.status).toBe('finding_open');
    expect(open?.findings).toEqual(['fnd_002']);
  });
  it('NIS2 leads with the CAF overlay and maps the injection finding to Art.21(2)(e)', () => {
    const envelope = validEnvelope();
    const projection = projectFramework(envelope, 'nis2');
    const byId = new Map(projection.controls.map((c) => [c.control_id, c]));
    expect(projection.overlay).toBe('UK NCSC CAF / Energy Supply-Chain Resilience');
    expect(byId.get('Art.21(2)(e)')?.status).toBe('finding_open');
    expect(byId.get('CAF A2')).toBeDefined();
    expect(byId.get('CAF A4')).toBeDefined();
    expect(byId.get('CAF B4')?.status).toBe('finding_open');
  });
  it('NIS2: carries every Article 21(2) measure, Article 21(3), Article 23 reporting and the CAF overlay once each with exact titles', () => {
    expect(NIS2_MATRIX.map((entry) => entry.id)).toEqual(Object.keys(EXPECTED_NIS2_TITLES));
    for (const entry of NIS2_MATRIX) expect(entry.title).toBe(EXPECTED_NIS2_TITLES[entry.id]);
    const projection = projectFramework(validEnvelope(), 'nis2');
    const ids = projection.controls.map((control) => control.control_id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toEqual([...Object.keys(EXPECTED_NIS2_TITLES), 'CAF A2', 'CAF A4', 'CAF B4']);
    const byId = new Map(projection.controls.map((control) => [control.control_id, control]));
    for (const [id, title] of Object.entries(EXPECTED_NIS2_TITLES)) expect(byId.get(id)?.title).toBe(title);
    expect(byId.get('Art.21(2)(c)')?.status).toBe('not_evidenced');
    expect(byId.get('Art.21(2)(g)')?.status).toBe('not_evidenced');
    expect(byId.get('Art.23(4)(a)')?.status).toBe('not_evidenced');
    expect(byId.get('Art.23(4)(a)')?.reason).toContain('process obligation');
    expect(byId.get('Art.23(4)(e)')?.title).toContain('a progress report at that time and a final report within one month of their handling of the incident');
    expect(projection.clocks).toEqual([]);
    const observed = validEnvelope();
    observed.findings_control_observations.control_observations.push({
      control_id: 'Art.21(2)(c)', framework: 'nis2', status: 'passed', scope: 'backup job', tested_item: 'restore drill',
      evidence_refs: ['ev_001'], reason: 'restore verified',
    });
    expect(projectFramework(observed, 'nis2').controls.find((control) => control.control_id === 'Art.21(2)(c)')?.status).toBe('evidenced');
    const reportingObserved = validEnvelope();
    reportingObserved.findings_control_observations.control_observations.push({
      control_id: 'Art.23(4)(a)', framework: 'nis2', status: 'passed', scope: TARGET, tested_item: 'early warning sent',
      evidence_refs: ['ev_001'], reason: 'observation cannot promote a process obligation',
    });
    reportingObserved.findings_control_observations.findings.push({
      ...reportingObserved.findings_control_observations.findings[0]!, finding_id: 'fnd_003',
      framework_mappings: [{ framework: 'nis2', control_id: 'Art.23(4)(a)' }],
    });
    const reporting = projectFramework(reportingObserved, 'nis2').controls.find((control) => control.control_id === 'Art.23(4)(a)');
    expect(reporting?.status).toBe('not_evidenced');
    expect(reporting?.findings).toEqual([]);
    expect(reporting?.evidence_refs).toEqual([]);
  });
  it('keeps warning and skipped apart from failures and never promotes none to evidenced', () => {
    const envelope = validEnvelope();
    envelope.findings_control_observations.control_observations.push(
      { control_id: 'CRA Annex I Part I(2)(d)', framework: 'eu_cra', status: 'warning', scope: TARGET, tested_item: 'auth check', evidence_refs: ['ev_001'], reason: 'warn only' },
      { control_id: 'CRA Annex I Part I(2)(e)', framework: 'eu_cra', status: 'skipped', scope: TARGET, tested_item: 'confidentiality check', evidence_refs: ['ev_001'], reason: 'not run' },
      { control_id: 'CRA Annex I Part I(2)(f)', framework: 'eu_cra', status: 'none', scope: TARGET, tested_item: 'integrity check', evidence_refs: ['ev_001'], reason: 'no result' },
    );
    const byId = new Map(projectFramework(envelope, 'eu_cra').controls.map((c) => [c.control_id, c]));
    expect(byId.get('CRA Annex I Part I(2)(d)')?.status).toBe('warning');
    expect(byId.get('CRA Annex I Part I(2)(e)')?.status).toBe('not_evidenced');
    expect(byId.get('CRA Annex I Part I(2)(f)')?.status).toBe('not_evidenced');
  });
});
describe('Executive 360 dossier', () => {
  it('renders two pages with the four sections, the report identity and the approved disclaimer', () => {
    const envelope = validEnvelope();
    const dossier = renderExecutive360(envelope);
    for (const heading of ['## Operational Risk Snapshot', '## Policy Posture', '## Staged Remediation Queue', '## Cryptographic Audit Trail']) {
      expect(dossier).toContain(heading);
    }
    expect(dossier).toContain('<!-- page 1 -->');
    expect(dossier).toContain('<!-- page 2 -->');
    expect(dossier).toContain(REPORT);
    expect(dossier).toContain(envelope.document_integrity.canonical_payload_digest);
    expect(dossier).toContain('| now | fnd_001 | high | reachable | platform | 2027-01-05T00:00:00Z | Parameterise the query. |');
    expect(dossier).toContain('binding: placeholder');
    expect(dossier).toContain(EVIDENCE_DISCLAIMER);
    expect(dossier).toContain('engine verdict: none');
  });
  it('is deterministic and renders the same bytes for the same envelope', () => {
    const envelope = validEnvelope();
    expect(renderExecutive360(envelope)).toBe(renderExecutive360(envelope));
  });
});
