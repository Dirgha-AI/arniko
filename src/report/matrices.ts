/**
 * The complete clause matrices the framework projections report against.
 *
 * IEC 62443-4-2:2019 has 58 base component requirements (CRs) across the seven
 * foundational requirements, plus the 62443-4-1 clause 9 SVV-1 testing clause
 * the annex already cites. The NIS2 matrix carries every Article 21(2) measure,
 * Article 21(3), and the Article 23 reporting obligations. A projection lists
 * every clause in its matrix, so a requirement the tool cannot evidence is
 * named `not_evidenced` rather than silently left out.
 */
export interface ReportClauseEntry {
  id: string;
  title: string;
  source: string;
  kind?: 'finding' | 'process';
}

export const IEC_62443_4_2_SOURCE = 'https://webstore.iec.ch/en/publication/34421';
export const IEC_62443_4_1_SOURCE = 'https://webstore.iec.ch/en/publication/33615';
export const NIS2_SOURCE = 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj';

export const IEC_62443_4_2_MATRIX: readonly ReportClauseEntry[] = [
  { id: '62443-4-1 SVV-1', title: 'Security requirements testing (62443-4-1 clause 9)', source: IEC_62443_4_1_SOURCE },
  { id: '62443-4-2 CR 1.1', title: 'Human user identification and authentication', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.2', title: 'Software process and device identification and authentication', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.3', title: 'Account management', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.4', title: 'Identifier management', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.5', title: 'Authenticator management', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.6', title: 'Wireless access management', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.7', title: 'Strength of password-based authentication', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.8', title: 'Public key infrastructure certificates', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.9', title: 'Strength of public key-based authentication', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.10', title: 'Authenticator feedback', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.11', title: 'Unsuccessful login attempts', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.12', title: 'System use notification', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.13', title: 'Access via untrusted networks', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 1.14', title: 'Strength of symmetric key-based authentication', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.1', title: 'Authorization enforcement', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.2', title: 'Wireless use control', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.3', title: 'Use control for portable and mobile devices', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.4', title: 'Mobile code', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.5', title: 'Session lock', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.6', title: 'Remote session termination', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.7', title: 'Concurrent session control', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.8', title: 'Auditable events', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.9', title: 'Audit storage capacity', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.10', title: 'Response to audit processing failures', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.11', title: 'Timestamps', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.12', title: 'Non-repudiation', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 2.13', title: 'Use of physical diagnostic and test interfaces', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.1', title: 'Communication integrity', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.2', title: 'Protection from malicious code', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.3', title: 'Security functionality verification', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.4', title: 'Software and information integrity', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.5', title: 'Input validation', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.6', title: 'Deterministic output', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.7', title: 'Error handling', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.8', title: 'Session integrity', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.9', title: 'Protection of audit information', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.10', title: 'Support for updates', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.11', title: 'Physical tamper resistance and detection', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.12', title: 'Provisioning product supplier roots of trust', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.13', title: 'Provisioning asset owner roots of trust', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 3.14', title: 'Integrity of the boot process', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 4.1', title: 'Information confidentiality', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 4.2', title: 'Information persistence', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 4.3', title: 'Use of cryptography', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 5.1', title: 'Network segmentation', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 5.2', title: 'Zone boundary protection', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 5.3', title: 'General-purpose person-to-person communication restrictions', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 5.4', title: 'Application partitioning', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 6.1', title: 'Audit log accessibility', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 6.2', title: 'Continuous monitoring', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 7.1', title: 'Denial of service protection', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 7.2', title: 'Resource management', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 7.3', title: 'Control system backup', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 7.4', title: 'Control system recovery and reconstitution', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 7.5', title: 'Emergency power', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 7.6', title: 'Network and security configuration settings', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 7.7', title: 'Least functionality', source: IEC_62443_4_2_SOURCE },
  { id: '62443-4-2 CR 7.8', title: 'Control system component inventory', source: IEC_62443_4_2_SOURCE },
];

export const NIS2_MATRIX: readonly ReportClauseEntry[] = [
  { id: 'Art.21(2)(a)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(a) (policies on risk analysis and information system security)', source: NIS2_SOURCE },
  { id: 'Art.21(2)(b)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(b) (incident handling)', source: NIS2_SOURCE },
  { id: 'Art.21(2)(c)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(c) (business continuity, such as backup management and disaster recovery, and crisis management)', source: NIS2_SOURCE },
  { id: 'Art.21(2)(d)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(d) (supply chain security, including security-related aspects concerning the relationships between each entity and its direct suppliers or service providers)', source: NIS2_SOURCE },
  { id: 'Art.21(2)(e)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(e) (security in network and information systems acquisition, development and maintenance, including vulnerability handling and disclosure)', source: NIS2_SOURCE },
  { id: 'Art.21(2)(f)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(f) (policies and procedures to assess the effectiveness of cybersecurity risk-management measures)', source: NIS2_SOURCE },
  { id: 'Art.21(2)(g)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(g) (basic cyber hygiene practices and cybersecurity training)', source: NIS2_SOURCE },
  { id: 'Art.21(2)(h)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(h) (policies and procedures regarding the use of cryptography and, where appropriate, encryption)', source: NIS2_SOURCE },
  { id: 'Art.21(2)(i)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(i) (human resources security, access control policies and asset management)', source: NIS2_SOURCE },
  { id: 'Art.21(2)(j)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(j) (the use of multi-factor authentication or continuous authentication solutions, secured voice, video and text communications and secured emergency communication systems within the entity, where appropriate)', source: NIS2_SOURCE },
  { id: 'Art.21(3)', title: 'NIS2 Directive (EU) 2022/2555 Art 21(3) (entities take into account the vulnerabilities specific to each direct supplier and service provider and the overall quality of products and cybersecurity practices of their suppliers and service providers, including their secure development procedures, and the results of the coordinated security risk assessments of critical supply chains under Article 22(1))', source: NIS2_SOURCE },
  { id: 'Art.23(1)', title: 'NIS2 Directive (EU) 2022/2555 Art 23(1) (notify, without undue delay, the CSIRT or competent authority of any incident that has a significant impact on the provision of their services)', source: NIS2_SOURCE, kind: 'process' },
  { id: 'Art.23(4)(a)', title: 'NIS2 Directive (EU) 2022/2555 Art 23(4)(a) (without undue delay and in any event within 24 hours of becoming aware of the significant incident, an early warning)', source: NIS2_SOURCE, kind: 'process' },
  { id: 'Art.23(4)(b)', title: 'NIS2 Directive (EU) 2022/2555 Art 23(4)(b) (without undue delay and in any event within 72 hours of becoming aware of the significant incident, an incident notification)', source: NIS2_SOURCE, kind: 'process' },
  { id: 'Art.23(4)(c)', title: 'NIS2 Directive (EU) 2022/2555 Art 23(4)(c) (upon the request of the CSIRT or competent authority, an intermediate report on relevant status updates)', source: NIS2_SOURCE, kind: 'process' },
  { id: 'Art.23(4)(d)', title: 'NIS2 Directive (EU) 2022/2555 Art 23(4)(d) (a final report not later than one month after the submission of the incident notification under point (b))', source: NIS2_SOURCE, kind: 'process' },
  { id: 'Art.23(4)(e)', title: 'NIS2 Directive (EU) 2022/2555 Art 23(4)(e) (in the event of an ongoing incident at the time of the submission of the final report referred to in point (d), a progress report at that time and a final report within one month of their handling of the incident)', source: NIS2_SOURCE, kind: 'process' },
];
