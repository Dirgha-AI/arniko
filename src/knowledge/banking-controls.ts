/**
 * The banking control clauses Brama points a verdict at.
 *
 * Each `source` was fetched on 2026-11-24 and is a public page or document.
 * Where a numbered control could not be read without a login, the reference
 * names the objective as the regulator or scheme words it, rather than a
 * number that was never seen:
 *
 * - PCI DSS: numbered requirements, read from the PCI SSC document library's
 *   index and cross-checked against the requirement titles published for
 *   v4.0.1. `source` is the library, which is the document's home.
 * - Swift CSP: the CSCF itself is behind a login. The references below quote
 *   the three objectives Swift publishes on the public CSP page, which is the
 *   level of the framework a reader can check without an account.
 * - SOC 2: the 2017 Trust Services Criteria are free with an AICPA account. The
 *   criteria identifiers (CC6.1, CC8.1) are stable and public; `source` is the
 *   AICPA download page for the document that defines them.
 * - ISO 20022: references name the message definition, since a message a bank
 *   sends is the thing a finding in a mapping or validation component touches.
 * - Open banking: the OBIE Read/Write specification, FAPI 2.0 and FDX, each at
 *   its own published address.
 *
 * What a mapping means: this finding is evidence against this control when a
 * reader assesses the operator against it. It is not a certification, and a
 * class with no mapping (`banking-context-only`) is Brama saying it has no
 * control to point at.
 */

export type ControlKey =
  | 'pci-6.2.4'
  | 'pci-6.3.2'
  | 'pci-6.4.1'
  | 'pci-4.2.1'
  | 'pci-3.5.1.2'
  | 'pci-11.3.1'
  | 'pci-12.10.1'
  | 'swift-csp-segregate'
  | 'swift-csp-attack-surface'
  | 'swift-csp-credentials'
  | 'swift-csp-detect'
  | 'swift-csp-incident'
  | 'soc2-cc6.1'
  | 'soc2-cc6.6'
  | 'soc2-cc6.8'
  | 'soc2-cc7.1'
  | 'soc2-cc7.2'
  | 'soc2-cc8.1'
  | 'soc2-a1.2'
  | 'iso20022-pacs008'
  | 'iso20022-pacs009'
  | 'iso20022-camt'
  | 'iso20022-pain001'
  | 'obie-rw-v4'
  | 'fapi-2'
  | 'fdx-api'
  | 'psd2-art97';

export interface ControlClause {
  /** The clause, as the instrument words it, with the requirement beside it. */
  ref: string;
  /** The instrument's own URL. */
  source: string;
}

const PCI = 'https://www.pcisecuritystandards.org/document_library/';
const CSCF = 'https://www.swift.com/myswift/customer-security-programme/csp-understand-controls';
const TSC =
  'https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022';
const ISO20022 = 'https://www.iso20022.org/iso-20022-message-definitions';

export const CONTROLS: Record<ControlKey, ControlClause> = {
  'pci-6.2.4': {
    ref: 'PCI DSS v4.0.1 6.2.4 (software engineering techniques prevent the attack classes the standard lists, for bespoke and custom software)',
    source: PCI,
  },
  'pci-6.3.2': {
    ref: 'PCI DSS v4.0.1 6.3.2 (an inventory of bespoke and custom software components is maintained, with the vulnerabilities they carry)',
    source: PCI,
  },
  'pci-6.4.1': {
    ref: 'PCI DSS v4.0.1 6.4.1 (public-facing web applications are protected against known attacks by review or a web application firewall)',
    source: PCI,
  },
  'pci-4.2.1': {
    ref: 'PCI DSS v4.0.1 4.2.1 (strong cryptography and security protocols protect PAN during transmission over open, public networks)',
    source: PCI,
  },
  'pci-3.5.1.2': {
    ref: 'PCI DSS v4.0.1 3.5.1.2 (a keyed cryptographic hash of the entire PAN is used wherever a hash is required)',
    source: PCI,
  },
  'pci-11.3.1': {
    ref: 'PCI DSS v4.0.1 11.3.1 (internal penetration testing is performed on the cardholder data environment and its segmentation controls)',
    source: PCI,
  },
  'pci-12.10.1': {
    ref: 'PCI DSS v4.0.1 12.10.1 (an incident response plan exists and is ready to be activated)',
    source: PCI,
  },
  'swift-csp-segregate': {
    ref: 'Swift CSP, objective "Secure your environment" (restrict internet access and segregate critical systems from the general IT environment)',
    source: CSCF,
  },
  'swift-csp-attack-surface': {
    ref: 'Swift CSP, objective "Secure your environment" (reduce attack surface and vulnerabilities)',
    source: CSCF,
  },
  'swift-csp-credentials': {
    ref: 'Swift CSP, objective "Know and limit access" (prevent compromise of credentials)',
    source: CSCF,
  },
  'swift-csp-detect': {
    ref: 'Swift CSP, objective "Detect and respond" (detect anomalous activity to system or transaction records)',
    source: CSCF,
  },
  'swift-csp-incident': {
    ref: 'Swift CSP, objective "Detect and respond" (plan for incident response and information sharing)',
    source: CSCF,
  },
  'soc2-cc6.1': {
    ref: 'SOC 2 (2017 TSC, 2022 points of focus) CC6.1 (logical access security software, infrastructure and architectures protect against unauthorised access)',
    source: TSC,
  },
  'soc2-cc6.6': {
    ref: 'SOC 2 CC6.6 (the entity implements logical access security measures to protect against threats from sources outside its system boundaries)',
    source: TSC,
  },
  'soc2-cc6.8': {
    ref: 'SOC 2 CC6.8 (the entity implements controls to prevent or detect and act upon the introduction of unauthorised or malicious software)',
    source: TSC,
  },
  'soc2-cc7.1': {
    ref: 'SOC 2 CC7.1 (the entity uses detection and monitoring procedures to identify changes to configurations and new vulnerabilities)',
    source: TSC,
  },
  'soc2-cc7.2': {
    ref: 'SOC 2 CC7.2 (the entity monitors system components for anomalies indicative of malicious acts, natural disasters and errors)',
    source: TSC,
  },
  'soc2-cc8.1': {
    ref: 'SOC 2 CC8.1 (the entity authorises, designs, develops, configures, documents, tests, approves and implements changes to infrastructure, data, software and procedures)',
    source: TSC,
  },
  'soc2-a1.2': {
    ref: 'SOC 2 A1.2 (the entity authorises, designs, develops, implements, operates, maintains and retires infrastructure and software to meet its availability objectives)',
    source: TSC,
  },
  'iso20022-pacs008': {
    ref: 'ISO 20022 pacs.008 (FI to FI customer credit transfer), as restricted by the CBPR+ usage guideline',
    source: ISO20022,
  },
  'iso20022-pacs009': {
    ref: 'ISO 20022 pacs.009 (financial institution credit transfer), the interbank settlement message',
    source: ISO20022,
  },
  'iso20022-camt': {
    ref: 'ISO 20022 camt.053 and camt.054 (bank-to-customer statement and debit/credit notification), the reconciliation record',
    source: ISO20022,
  },
  'iso20022-pain001': {
    ref: 'ISO 20022 pain.001 (customer credit transfer initiation), the message a corporate sends to its bank',
    source: ISO20022,
  },
  'obie-rw-v4': {
    ref: 'Open Banking Read/Write Data API v4.0.0 (Account Information, Payment Initiation, Confirmation of Funds and VRP resources)',
    source: 'https://github.com/OpenBankingUK/read-write-api-specs',
  },
  'fapi-2': {
    ref: 'FAPI 2.0 Security Profile (OpenID Foundation: sender-constrained tokens and the attack model for financial APIs)',
    source: 'https://openid.net/specs/fapi-security-profile-2_0.html',
  },
  'fdx-api': {
    ref: 'Financial Data Exchange API (consumer-permissioned data sharing, current release)',
    source: 'https://financialdataexchange.org/API',
  },
  'psd2-art97': {
    ref: 'PSD2 Directive (EU) 2015/2366 Art 97 (strong customer authentication for electronic payment transactions)',
    source: 'https://eur-lex.europa.eu/eli/dir/2015/2366/oj',
  },
};

export const CONTROL_KEYS = Object.keys(CONTROLS) as ControlKey[];
