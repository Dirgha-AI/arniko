/**
 * The energy control clauses Rama points a verdict at.
 *
 * Every `ref` below was read from the instrument itself and its clause text
 * quoted during the energy sector research delivered on 2026-11-24, which is
 * recorded in the crew drive at `handoffs/ARNI-28/reports/ARNI-28.md` §3.1 and
 * whose inventory is `handoffs/ARNI-28/gen/controls.py`. `source` is the
 * instrument's own URL, so a reader can re-fetch and re-read the clause.
 *
 * What a mapping means: this finding is evidence against this control when a
 * reader assesses the operator against it. It is not a certification, and a
 * class with no mapping (`energy-context-only`) is Rama saying it has no control
 * to point at.
 */

export type ControlKey =
  | 'cip007-1.1'
  | 'cip007-4.1'
  | 'cip007-5.2'
  | 'cip013-1.2.4'
  | 'cip013-1.2.5'
  | 'cfr73-54'
  | 'nis2-21-2-a'
  | 'nis2-21-2-b'
  | 'nis2-21-2-d'
  | 'nis2-21-2-e'
  | 'nis2-21-2-f'
  | 'nis2-21-2-h'
  | 'nis2-21-2-i'
  | 'nis2-21-2-j'
  | 'nis2-21-3'
  | 'nis2-23-4'
  | 'caf-b4'
  | 'caf-a2'
  | 'caf-a4'
  | 'iec62443-svv1'
  | 'iec62443-svv2'
  | 'iec62443-cr1.1'
  | 'iec62443-cr1.5'
  | 'iec62443-cr2.1'
  | 'iec62443-cr2.8'
  | 'iec62443-cr3.1'
  | 'iec62443-cr3.2'
  | 'iec62443-cr3.4'
  | 'iec62443-cr3.5'
  | 'iec62443-cr4.1'
  | 'iec62443-cr4.3'
  | 'iec62443-cr5.1'
  | 'iec62443-cr7.6'
  | 'iec62443-cr7.7'
  | 'iec62443-cr7.8'
  | 'iec62351-3'
  | 'cra-annex-i'
  | 'dlms-gb'
  | 'nist800-82';

export interface ControlClause {
  /** The clause, as the instrument words it, with the requirement beside it. */
  ref: string;
  /** The instrument's own URL. */
  source: string;
}

export const CONTROLS: Record<ControlKey, ControlClause> = {
  'cip007-1.1': {
    ref: 'NERC CIP-007-6 R1 Part 1.1 (enable only needed ports and services)',
    source: 'https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-007-6.pdf',
  },
  'cip007-4.1': {
    ref: 'NERC CIP-007-6 R4 Part 4.1.1-4.1.2 (log detected successful and failed login attempts)',
    source: 'https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-007-6.pdf',
  },
  'cip007-5.2': {
    ref: 'NERC CIP-007-6 R5 Part 5.2 (identify and inventory enabled default or generic account types)',
    source: 'https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-007-6.pdf',
  },
  'cip013-1.2.4': {
    ref: 'NERC CIP-013-2 R1 Part 1.2.4 (vendors disclose known vulnerabilities in products and services provided)',
    source: 'https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-013-2.pdf',
  },
  'cip013-1.2.5': {
    ref: 'NERC CIP-013-2 R1 Part 1.2.5 (verification of software integrity and authenticity of all software and patches)',
    source: 'https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-013-2.pdf',
  },
  'cfr73-54': {
    ref: '10 CFR 73.54(a)(1) (protect digital systems associated with safety-related and important-to-safety functions)',
    source: 'https://www.ecfr.gov/current/title-10/chapter-I/part-73/subpart-F/section-73.54',
  },
  'nis2-21-2-a': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(a) (risk analysis and information system security policies)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'nis2-21-2-b': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(b) (incident handling)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'nis2-21-2-d': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(d) (supply chain security)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'nis2-21-2-e': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(e) (security in acquisition, development and maintenance, including vulnerability handling and disclosure)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'nis2-21-2-f': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(f) (policies and procedures to assess the effectiveness of cybersecurity risk-management measures)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'nis2-21-2-h': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(h) (policies and procedures on the use of cryptography and, where appropriate, encryption)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'nis2-21-2-i': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(i) (human resources security, access control policies and asset management)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'nis2-21-2-j': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 21(2)(j) (multi-factor or continuous authentication, secured communications)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'nis2-21-3': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 21(3) (direct suppliers\' secure development procedures, assessed across the supply chain)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'nis2-23-4': {
    ref: 'NIS2 Directive (EU) 2022/2555 Art 23(4)(a) (early warning within 24 hours of awareness)',
    source: 'https://eur-lex.europa.eu/eli/dir/2022/2555/oj',
  },
  'caf-b4': {
    ref: 'NCSC Cyber Assessment Framework v4.0 B4 System security (vulnerability management, penetration testing)',
    source: 'https://www.ncsc.gov.uk/collection/cyber-assessment-framework/caf-objective-b/principle-b4-system-security',
  },
  'caf-a2': {
    ref: 'NCSC Cyber Assessment Framework v4.0 A2 Risk management (penetration testing, technology assurance)',
    source: 'https://www.ncsc.gov.uk/collection/cyber-assessment-framework/caf-objective-a-managing-security-risk/principle-a2-risk-management',
  },
  'caf-a4': {
    ref: 'NCSC Cyber Assessment Framework v4.0 A4 Supply chain (secure development and vulnerability disclosure)',
    source: 'https://www.ncsc.gov.uk/collection/cyber-assessment-framework/caf-objective-a-managing-security-risk/principle-a4-supply-chain',
  },
  'iec62443-svv1': {
    ref: 'IEC 62443-4-1:2018 cl. 9 SVV-1 (security requirements testing)',
    source: 'https://webstore.iec.ch/en/publication/33615',
  },
  'iec62443-svv2': {
    ref: 'IEC 62443-4-1:2018 cl. 9.3 SVV-2 (test that each threat-model mitigation works as designed)',
    source: 'https://webstore.iec.ch/en/publication/33615',
  },
  'iec62443-cr1.1': {
    ref: 'IEC 62443-4-2:2019 CR 1.1 (identification and authentication control)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr1.5': {
    ref: 'IEC 62443-4-2:2019 CR 1.5 (authenticator management)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr2.1': {
    ref: 'IEC 62443-4-2:2019 CR 2.1 (authorization enforcement)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr2.8': {
    ref: 'IEC 62443-4-2:2019 CR 2.8 (auditable events)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr3.1': {
    ref: 'IEC 62443-4-2:2019 CR 3.1 (communication integrity)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr3.2': {
    ref: 'IEC 62443-4-2:2019 CR 3.2 (protection from malicious code)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr3.4': {
    ref: 'IEC 62443-4-2:2019 CR 3.4 (software and information integrity)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr3.5': {
    ref: 'IEC 62443-4-2:2019 CR 3.5 (input validation)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr4.1': {
    ref: 'IEC 62443-4-2:2019 CR 4.1 (information confidentiality)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr4.3': {
    ref: 'IEC 62443-4-2:2019 CR 4.3 (use of cryptography)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr5.1': {
    ref: 'IEC 62443-4-2:2019 CR 5.1 (network segmentation)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr7.6': {
    ref: 'IEC 62443-4-2:2019 CR 7.6 (network and security configuration settings)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr7.7': {
    ref: 'IEC 62443-4-2:2019 CR 7.7 (least functionality)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62443-cr7.8': {
    ref: 'IEC 62443-4-2:2019 CR 7.8 (control system component inventory)',
    source: 'https://webstore.iec.ch/en/publication/34421',
  },
  'iec62351-3': {
    ref: 'IEC 62351-3:2023 (security for profiles including TCP/IP, TLS mutual authentication)',
    source: 'https://webstore.iec.ch/en/publication/68410',
  },
  'cra-annex-i': {
    ref: 'Cyber Resilience Act (EU) 2024/2847 Annex I Part I (essential cybersecurity requirements for products with digital elements)',
    source: 'https://eur-lex.europa.eu/eli/reg/2024/2847/oj',
  },
  'dlms-gb': {
    ref: 'DLMS UA 1000-2 Ed.12 (2025) Table 42 (security policy values) and Table 50 (HLS authentication mechanisms)',
    source: 'https://www.dlms.com/wp-content/uploads/2025/06/Excerpts-DLMS-Green-Book-Ed-12-v1.0.pdf',
  },
  'nist800-82': {
    ref: 'NIST SP 800-82 Rev.3 (Guide to Operational Technology Security)',
    source: 'https://csrc.nist.gov/pubs/sp/800/82/r3/final',
  },
};

export const CONTROL_KEYS = Object.keys(CONTROLS) as ControlKey[];
