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
import { REPORT, TARGET, validEnvelope, validInput } from './evidence-fixture.js';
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
