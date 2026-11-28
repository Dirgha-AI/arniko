/**
 * Control-to-finding mappings for the frameworks Arniko reports against.
 *
 * These are relationships between a class of weakness and the audited control
 * that expects it to be prevented or detected. They are review aids: a mapped
 * finding is evidence to discuss with an auditor, not a certification, and an
 * unmapped finding means only that this table has no entry for it.
 *
 * Keys are, in the order a finding is matched: the CWE identifier it carries,
 * the rule id that produced it, the class of result it declares (`category` on a
 * ScanFinding), or the scanner id. A scanner key is only used for a scanner
 * whose findings are all of one class; a mixed scanner such as Trivy reports
 * vulnerabilities, exposed secrets, and misconfigurations under one tool id, so
 * its findings map by category instead. No entry here grants a compliance
 * status.
 *
 * Six frameworks are carried. The three commercial-audit ones (SOC 2, ISO
 * 27001, PCI DSS) were the original set. NIS2, IEC 62443-4-2 and NIST SP 800-53
 * were added for the regulated-infrastructure buyers whose auditor reads
 * findings by clause: an Ofgem NIS submission asks for a rationale and
 * evidence per CAF outcome, and a component supplier's 62443 evidence pack asks
 * for a CR per finding. Every entry names the clause, not a family.
 *
 * An empty control list is a statement: this framework has no control that this
 * class of weakness bears on. It is never a placeholder for "not looked up".
 */

import { CONTROLS, type ControlKey } from '../knowledge/controls.js';

export type Framework = 'soc2' | 'iso27001' | 'pci-dss' | 'nis2' | 'iec62443' | 'nist800-53';

export const FRAMEWORKS: readonly Framework[] = [
  'soc2',
  'iso27001',
  'pci-dss',
  'nis2',
  'iec62443',
  'nist800-53',
];

/** The framework as its own auditor names it, for a report header. */
export const FRAMEWORK_LABELS: Record<Framework, string> = {
  soc2: 'SOC 2 (Trust Services Criteria, 2017)',
  iso27001: 'ISO/IEC 27001:2022 (Annex A)',
  'pci-dss': 'PCI DSS 4.0.1',
  nis2: 'NIS2 Directive (EU) 2022/2555, Article 21',
  iec62443: 'IEC 62443-4-2:2019 (and 4-1 clause 9)',
  'nist800-53': 'NIST SP 800-53 Rev. 5',
};

export type MappingKeyKind = 'cwe' | 'rule' | 'category' | 'tool';

export interface ControlMapping {
  /** `CWE-89`, a rule id, a finding category, or a scanner id. */
  key: string;
  kind: MappingKeyKind;
  controls: Record<Framework, readonly string[]>;
  /** Why the controls apply, in one sentence. */
  rationale: string;
}

/** The three commercial-audit frameworks, which every entry carries. */
type CommercialControls = Pick<ControlMapping['controls'], 'soc2' | 'iso27001' | 'pci-dss'>;

/** The three regulated frameworks, which every entry carries. */
type RegulatedControls = Pick<ControlMapping['controls'], 'nis2' | 'iec62443' | 'nist800-53'>;

/** A code-level weakness: prevention by secure development, detection by scanning. */
const codeWeakness = (controls: { iso: string[]; pci: string[] }): CommercialControls => ({
  soc2: ['CC7.1', 'CC8.1'],
  iso27001: controls.iso,
  'pci-dss': controls.pci,
});

/** A credential or secret exposed in the tree. */
const credentialWeakness: CommercialControls = {
  soc2: ['CC6.1', 'CC6.8'],
  iso27001: ['A.8.5', 'A.8.12'],
  'pci-dss': ['8.3.1'],
};

/** A vulnerable or unmaintained third-party component. */
const vulnerableComponent: CommercialControls = {
  soc2: ['CC7.1'],
  iso27001: ['A.8.8'],
  'pci-dss': ['6.3.3'],
};

/**
 * NIS2 Article 21(2) measures, by the class of weakness they govern.
 *
 * (e) covers security in acquisition, development and maintenance, including
 * vulnerability handling. (d) and Article 21(3) cover the supply chain and a
 * supplier's secure development procedures. (i) covers access control policy
 * and asset management. (h) covers cryptography. (b) and (f) cover incident
 * handling and measuring whether the measures work. (a) is the risk-analysis
 * and policy duty a configuration standard rests on.
 */
const NIS2 = {
  development: ['Art.21(2)(e)'],
  supplyChain: ['Art.21(2)(d)', 'Art.21(3)'],
  access: ['Art.21(2)(i)'],
  authentication: ['Art.21(2)(i)', 'Art.21(2)(j)'],
  cryptography: ['Art.21(2)(h)'],
  logging: ['Art.21(2)(b)', 'Art.21(2)(f)'],
  configuration: ['Art.21(2)(a)'],
} as const;

/** IEC 62443-4-2 component requirements, and 62443-4-1 clause 9 for development. */
const IEC = {
  /** Security requirements testing in the product development lifecycle. */
  requirementsTesting: ['62443-4-1 SVV-1'],
  humanAuthentication: ['62443-4-2 CR 1.1'],
  authenticatorManagement: ['62443-4-2 CR 1.5'],
  authorization: ['62443-4-2 CR 2.1'],
  auditableEvents: ['62443-4-2 CR 2.8'],
  communicationIntegrity: ['62443-4-2 CR 3.1'],
  maliciousCode: ['62443-4-2 CR 3.2'],
  softwareIntegrity: ['62443-4-2 CR 3.4'],
  inputValidation: ['62443-4-2 CR 3.5'],
  confidentiality: ['62443-4-2 CR 4.1'],
  cryptography: ['62443-4-2 CR 4.3'],
  networkSegmentation: ['62443-4-2 CR 5.1'],
  configurationSettings: ['62443-4-2 CR 7.6'],
  leastFunctionality: ['62443-4-2 CR 7.7'],
  componentInventory: ['62443-4-2 CR 7.8'],
} as const;

/** NIST SP 800-53 Rev. 5 controls. */
const NIST = {
  accountManagement: ['AC-2'],
  accessEnforcement: ['AC-3'],
  informationFlow: ['AC-4'],
  leastPrivilege: ['AC-6'],
  auditInformation: ['AU-9'],
  configurationSettings: ['CM-6'],
  leastFunctionality: ['CM-7'],
  authenticatorManagement: ['IA-5'],
  authentication: ['IA-2'],
  vulnerabilityScanning: ['RA-5'],
  flawRemediation: ['SI-2'],
  developerTesting: ['SA-11'],
  boundaryProtection: ['SC-7'],
  transmissionIntegrity: ['SC-8'],
  cryptography: ['SC-13'],
  sessionAuthenticity: ['SC-23'],
  informationAtRest: ['SC-28'],
  maliciousCode: ['SI-3'],
  integrity: ['SI-7'],
  inputValidation: ['SI-10'],
  supplyChain: ['SR-3', 'SR-11'],
} as const;

/** The three new frameworks for an input-handling weakness. */
const INPUT_HANDLING: RegulatedControls = {
  nis2: [...NIS2.development],
  iec62443: [...IEC.inputValidation],
  'nist800-53': [...NIST.inputValidation],
};

/** The three new frameworks for an exposed credential. */
const CREDENTIAL: RegulatedControls = {
  nis2: [...NIS2.access],
  iec62443: [...IEC.authenticatorManagement],
  'nist800-53': [...NIST.authenticatorManagement, ...NIST.accountManagement],
};

/** The three new frameworks for a known-vulnerable component. */
const KNOWN_VULNERABLE_COMPONENT: RegulatedControls = {
  nis2: [...NIS2.supplyChain],
  iec62443: [...IEC.componentInventory],
  'nist800-53': [...NIST.vulnerabilityScanning, ...NIST.flawRemediation],
};

/** The three new frameworks for a coding weakness with no class of its own. */
const STATIC_ANALYSIS: RegulatedControls = {
  nis2: [...NIS2.development],
  iec62443: [...IEC.requirementsTesting],
  'nist800-53': [...NIST.developerTesting, ...NIST.inputValidation],
};

export const CONTROL_MAPPINGS: readonly ControlMapping[] = [
  {
    key: 'CWE-22',
    kind: 'cwe',
    controls: { ...codeWeakness({ iso: ['A.8.28', 'A.8.26'], pci: ['6.2.4'] }), ...INPUT_HANDLING },
    rationale: 'Path traversal is one of the attack classes secure coding and code review must prevent (PCI DSS 6.2.4).',
  },
  {
    key: 'CWE-78',
    kind: 'cwe',
    controls: { ...codeWeakness({ iso: ['A.8.28', 'A.8.26'], pci: ['6.2.4'] }), ...INPUT_HANDLING },
    rationale: 'OS command injection is an injection class PCI DSS 6.2.4 names, and ISO A.8.28 requires the coding controls that stop it.',
  },
  {
    key: 'CWE-79',
    kind: 'cwe',
    controls: { ...codeWeakness({ iso: ['A.8.28', 'A.8.26'], pci: ['6.2.4', '6.4.1'] }), ...INPUT_HANDLING },
    rationale: 'Cross-site scripting is an injection class PCI DSS 6.2.4 names and a public-facing web attack PCI DSS 6.4.1 must block.',
  },
  {
    key: 'CWE-89',
    kind: 'cwe',
    controls: { ...codeWeakness({ iso: ['A.8.28', 'A.8.26'], pci: ['6.2.4', '6.4.1'] }), ...INPUT_HANDLING },
    rationale: 'SQL injection is the canonical injection class PCI DSS 6.2.4 names, and an application-security requirement under ISO A.8.26.',
  },
  {
    key: 'CWE-94',
    kind: 'cwe',
    controls: { ...codeWeakness({ iso: ['A.8.28', 'A.8.26'], pci: ['6.2.4'] }), ...INPUT_HANDLING },
    rationale: 'Code injection bypasses the input handling PCI DSS 6.2.4 requires and ISO A.8.28 covers in secure coding.',
  },
  {
    key: 'CWE-95',
    kind: 'cwe',
    controls: { ...codeWeakness({ iso: ['A.8.28', 'A.8.26'], pci: ['6.2.4'] }), ...INPUT_HANDLING },
    rationale: 'Dynamic code evaluation on untrusted input is an injection class PCI DSS 6.2.4 requires developers to prevent.',
  },
  {
    key: 'CWE-117',
    kind: 'cwe',
    controls: {
      soc2: ['CC7.2'],
      iso27001: ['A.8.15'],
      'pci-dss': ['10.2'],
      nis2: [...NIS2.logging],
      iec62443: [...IEC.auditableEvents],
      'nist800-53': [...NIST.auditInformation, ...NIST.inputValidation],
    },
    rationale: 'Log injection corrupts the audit trail that SOC 2 CC7.2 monitoring, ISO A.8.15 logging and PCI DSS 10.2 depend on.',
  },
  {
    key: 'CWE-200',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.1'],
      iso27001: ['A.8.12'],
      'pci-dss': ['3.5.1'],
      nis2: [...NIS2.access],
      iec62443: [...IEC.confidentiality],
      'nist800-53': [...NIST.informationFlow],
    },
    rationale: 'Exposure of sensitive information defeats the access restriction (SOC 2 CC6.1, ISO A.8.12) and stored-data protection (PCI DSS 3.5.1) controls.',
  },
  {
    key: 'CWE-259',
    kind: 'cwe',
    controls: { ...credentialWeakness, ...CREDENTIAL },
    rationale: 'A hard-coded password is an unrecoverable shared credential, against the authentication controls SOC 2 CC6.1, ISO A.8.5 and PCI DSS 8.3.1 expect.',
  },
  {
    key: 'CWE-287',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.1'],
      iso27001: ['A.8.5'],
      'pci-dss': ['8.3.1'],
      nis2: [...NIS2.authentication],
      iec62443: [...IEC.humanAuthentication],
      'nist800-53': [...NIST.authentication],
    },
    rationale: 'Improper authentication is the control subject of SOC 2 CC6.1, ISO A.8.5 and PCI DSS 8.3.1.',
  },
  {
    key: 'CWE-306',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.1'],
      iso27001: ['A.8.5'],
      'pci-dss': ['8.3.1'],
      nis2: [...NIS2.authentication],
      iec62443: [...IEC.humanAuthentication, ...IEC.authorization],
      'nist800-53': [...NIST.authentication, ...NIST.accessEnforcement],
    },
    rationale: 'A critical function reachable without authentication leaves SOC 2 CC6.1, ISO A.8.5 and PCI DSS 8.3.1 with nothing to enforce.',
  },
  {
    key: 'CWE-312',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.1'],
      iso27001: ['A.8.24', 'A.8.12'],
      'pci-dss': ['3.5.1'],
      nis2: [...NIS2.cryptography],
      iec62443: [...IEC.confidentiality],
      'nist800-53': [...NIST.informationAtRest, ...NIST.cryptography],
    },
    rationale: 'Cleartext storage of sensitive data is what ISO A.8.24 cryptography and PCI DSS 3.5.1 stored-data protection forbid.',
  },
  {
    key: 'CWE-319',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.7'],
      iso27001: ['A.8.24', 'A.8.20'],
      'pci-dss': ['4.2.1'],
      nis2: [...NIS2.cryptography],
      iec62443: [...IEC.communicationIntegrity, ...IEC.confidentiality],
      'nist800-53': [...NIST.transmissionIntegrity, ...NIST.cryptography],
    },
    rationale: 'Cleartext transmission breaches the transmission restriction (SOC 2 CC6.7), crypto use (ISO A.8.24) and PCI DSS 4.2.1.',
  },
  {
    key: 'CWE-327',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.7'],
      iso27001: ['A.8.24'],
      'pci-dss': ['4.2.1'],
      nis2: [...NIS2.cryptography],
      iec62443: [...IEC.cryptography],
      'nist800-53': [...NIST.cryptography],
    },
    rationale: 'A broken or risky cryptographic algorithm fails ISO A.8.24 and the strong-cryptography requirement in PCI DSS 4.2.1.',
  },
  {
    key: 'CWE-328',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.7'],
      iso27001: ['A.8.24'],
      'pci-dss': ['4.2.1'],
      nis2: [...NIS2.cryptography],
      iec62443: [...IEC.cryptography],
      'nist800-53': [...NIST.cryptography],
    },
    rationale: 'A weak hash (MD5, SHA-1) fails the strong-cryptography requirement in PCI DSS 4.2.1 and the algorithm choice ISO A.8.24 governs.',
  },
  {
    key: 'CWE-330',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.1'],
      iso27001: ['A.8.24'],
      'pci-dss': ['6.2.4'],
      nis2: [...NIS2.cryptography],
      iec62443: [...IEC.cryptography],
      'nist800-53': [...NIST.cryptography],
    },
    rationale: 'Predictable values undermine the keys and tokens ISO A.8.24 governs and the secure coding PCI DSS 6.2.4 requires.',
  },
  {
    key: 'CWE-352',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.6'],
      iso27001: ['A.8.28', 'A.8.26'],
      'pci-dss': ['6.2.4', '6.4.1'],
      nis2: [...NIS2.development],
      iec62443: [...IEC.authorization, ...IEC.inputValidation],
      'nist800-53': [...NIST.sessionAuthenticity, ...NIST.inputValidation],
    },
    rationale: 'Cross-site request forgery is a public-facing web attack (PCI DSS 6.4.1) that secure coding must prevent (ISO A.8.28).',
  },
  {
    key: 'CWE-434',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.6'],
      iso27001: ['A.8.28'],
      'pci-dss': ['6.2.4'],
      ...INPUT_HANDLING,
    },
    rationale: 'Unrestricted file upload lets untrusted input become executable content, against ISO A.8.28 and PCI DSS 6.2.4.',
  },
  {
    key: 'CWE-494',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.8', 'CC8.1'],
      iso27001: ['A.5.21', 'A.8.7'],
      'pci-dss': ['6.2.4'],
      nis2: [...NIS2.supplyChain],
      iec62443: [...IEC.softwareIntegrity, ...IEC.maliciousCode],
      'nist800-53': [...NIST.integrity, ...NIST.supplyChain],
    },
    rationale: 'Code fetched without an integrity check breaks the supply-chain integrity ISO A.5.21 and the malware prevention SOC 2 CC6.8 cover.',
  },
  {
    key: 'CWE-502',
    kind: 'cwe',
    controls: { ...codeWeakness({ iso: ['A.8.28', 'A.8.26'], pci: ['6.2.4'] }), ...INPUT_HANDLING },
    rationale: 'Deserialising untrusted data is an injection class PCI DSS 6.2.4 names, and ISO A.8.28 requires input handling that prevents it.',
  },
  {
    key: 'CWE-506',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.8', 'CC7.1'],
      iso27001: ['A.8.7', 'A.5.21'],
      'pci-dss': ['6.2.4'],
      nis2: [...NIS2.supplyChain],
      iec62443: [...IEC.maliciousCode, ...IEC.softwareIntegrity],
      'nist800-53': [...NIST.maliciousCode, ...NIST.integrity],
    },
    rationale: 'Embedded malicious code is the threat ISO A.8.7 malware protection and SOC 2 CC6.8 exist to detect.',
  },
  {
    key: 'CWE-532',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.1', 'CC7.2'],
      iso27001: ['A.8.12', 'A.8.15'],
      'pci-dss': ['3.5.1'],
      nis2: [...NIS2.logging],
      iec62443: [...IEC.confidentiality, ...IEC.auditableEvents],
      'nist800-53': [...NIST.auditInformation, ...NIST.informationAtRest],
    },
    rationale: 'Sensitive data written to logs escapes the access restriction of ISO A.8.12 and the stored-data protection of PCI DSS 3.5.1.',
  },
  {
    key: 'CWE-798',
    kind: 'cwe',
    controls: { ...credentialWeakness, ...CREDENTIAL },
    rationale: 'Hard-coded credentials cannot be rotated or attributed, which the authentication controls in ISO A.8.5 and PCI DSS 8.3.1 rely on.',
  },
  {
    key: 'CWE-862',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.1', 'CC6.3'],
      iso27001: ['A.8.3', 'A.8.2'],
      'pci-dss': ['7.2'],
      nis2: [...NIS2.access],
      iec62443: [...IEC.authorization],
      'nist800-53': [...NIST.accessEnforcement, ...NIST.leastPrivilege],
    },
    rationale: 'A missing authorisation check removes the least-privilege control in SOC 2 CC6.3, ISO A.8.3 and PCI DSS 7.2.',
  },
  {
    key: 'CWE-863',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.1', 'CC6.3'],
      iso27001: ['A.8.3', 'A.8.2'],
      'pci-dss': ['7.2'],
      nis2: [...NIS2.access],
      iec62443: [...IEC.authorization],
      'nist800-53': [...NIST.accessEnforcement, ...NIST.leastPrivilege],
    },
    rationale: 'An incorrect authorisation check gives access the least-privilege control in SOC 2 CC6.3, ISO A.8.3 and PCI DSS 7.2 withholds.',
  },
  {
    key: 'CWE-918',
    kind: 'cwe',
    controls: {
      soc2: ['CC6.6'],
      iso27001: ['A.8.20', 'A.8.28'],
      'pci-dss': ['6.2.4', '6.4.1'],
      nis2: [...NIS2.development],
      iec62443: [...IEC.inputValidation, ...IEC.networkSegmentation],
      'nist800-53': [...NIST.inputValidation, ...NIST.boundaryProtection],
    },
    rationale: 'Server-side request forgery crosses the network boundary ISO A.8.20 restricts and is a public-facing attack under PCI DSS 6.4.1.',
  },
  {
    key: 'CWE-937',
    kind: 'cwe',
    controls: { ...vulnerableComponent, ...KNOWN_VULNERABLE_COMPONENT },
    rationale: 'A component with known vulnerabilities is what the vulnerability management controls in ISO A.8.8 and PCI DSS 6.3.3 track and patch.',
  },
  {
    key: 'CWE-1035',
    kind: 'cwe',
    controls: { ...vulnerableComponent, ...KNOWN_VULNERABLE_COMPONENT },
    rationale: 'The 2017 OWASP rank for known-vulnerable components, mapped to the same vulnerability management controls.',
  },
  {
    key: 'CWE-1104',
    kind: 'cwe',
    controls: { ...vulnerableComponent, ...KNOWN_VULNERABLE_COMPONENT },
    rationale: 'An unmaintained component receives no fixes, against ISO A.8.8 and PCI DSS 6.3.3 patch management.',
  },
  {
    key: 'CWE-1395',
    kind: 'cwe',
    controls: { ...vulnerableComponent, ...KNOWN_VULNERABLE_COMPONENT },
    rationale: 'A dependency on a vulnerable third-party component is the inventory-and-patch obligation in ISO A.8.8 and PCI DSS 6.3.3.',
  },
  {
    key: 'vulnerability',
    kind: 'category',
    controls: { ...vulnerableComponent, ...KNOWN_VULNERABLE_COMPONENT },
    rationale: 'A finding about a known-vulnerable package or image layer is the vulnerability management ISO A.8.8 and PCI DSS 6.3.3 require to be tracked and patched.',
  },
  {
    key: 'secret',
    kind: 'category',
    controls: { ...credentialWeakness, ...CREDENTIAL },
    rationale: 'An exposed secret is a credential in the tree, governed by the authentication controls above.',
  },
  {
    key: 'misconfiguration',
    kind: 'category',
    controls: {
      soc2: ['CC7.1', 'CC8.1'],
      iso27001: ['A.8.9'],
      'pci-dss': ['2.2'],
      nis2: [...NIS2.configuration],
      iec62443: [...IEC.configurationSettings, ...IEC.leastFunctionality],
      'nist800-53': [...NIST.configurationSettings, ...NIST.leastFunctionality],
    },
    rationale: 'A configuration finding is a deviation from the configuration standards PCI DSS 2.2 and ISO A.8.9 require.',
  },
  {
    key: 'betterleaks',
    kind: 'tool',
    controls: { ...credentialWeakness, ...CREDENTIAL },
    rationale: 'Secret scanning findings are committed credentials, governed by the authentication controls above.',
  },
  {
    key: 'opengrep',
    kind: 'tool',
    controls: {
      ...codeWeakness({ iso: ['A.8.28'], pci: ['6.2.4'] }),
      ...STATIC_ANALYSIS,
    },
    rationale: 'Static analysis findings are coding weaknesses that ISO A.8.28 and PCI DSS 6.2.4 require to be prevented.',
  },
  {
    key: 'bearer',
    kind: 'tool',
    controls: {
      ...codeWeakness({ iso: ['A.8.28'], pci: ['6.2.4'] }),
      ...STATIC_ANALYSIS,
    },
    rationale: 'Data-flow findings name a source, a sink and the route between them, which is the coding weakness ISO A.8.28 and PCI DSS 6.2.4 require to be prevented.',
  },
  {
    key: 'trufflehog',
    kind: 'tool',
    controls: { ...credentialWeakness, ...CREDENTIAL },
    rationale: 'Secret scanning findings are committed credentials, governed by the authentication controls above.',
  },
  {
    key: 'grype',
    kind: 'tool',
    controls: { ...vulnerableComponent, ...KNOWN_VULNERABLE_COMPONENT },
    rationale: 'Grype reports vulnerable packages, which ISO A.8.8 and PCI DSS 6.3.3 require to be tracked and patched.',
  },
  {
    key: 'bandit',
    kind: 'tool',
    controls: {
      ...codeWeakness({ iso: ['A.8.28'], pci: ['6.2.4'] }),
      ...STATIC_ANALYSIS,
    },
    rationale: 'Static analysis findings are coding weaknesses that ISO A.8.28 and PCI DSS 6.2.4 require to be prevented.',
  },
  {
    key: 'eslint-security',
    kind: 'tool',
    controls: {
      ...codeWeakness({ iso: ['A.8.28'], pci: ['6.2.4'] }),
      ...STATIC_ANALYSIS,
    },
    rationale: 'Static analysis findings are coding weaknesses that ISO A.8.28 and PCI DSS 6.2.4 require to be prevented.',
  },
];

const BY_KEY = new Map(CONTROL_MAPPINGS.map((mapping) => [mapping.key, mapping]));

export function normalizeMatchKey(key: string): string {
  const trimmed = key.trim();
  // Scanners report a CWE either bare (`CWE-89`) or with its title
  // (`CWE-798: Use of Hard-coded Credentials`); both name the same weakness.
  const cwe = /^cwe[- ]?(\d+)/i.exec(trimmed);
  if (cwe?.[1]) return `CWE-${cwe[1]}`;
  return trimmed.toLowerCase();
}

/** Controls of `framework` that a CWE, rule id, or tool id maps to; empty when unmapped. */
export function controlsFor(key: string, framework: Framework): readonly string[] {
  return BY_KEY.get(normalizeMatchKey(key))?.controls[framework] ?? [];
}

/** Bumped when the table changes meaning. A report names it so two runs can be compared. */
export const MAPPING_VERSION = 'control-mappings/3';

/**
 * The clause text behind an identifier, where the crew already holds it.
 *
 * The energy layer (`src/knowledge/controls.ts`) reads NIS2 and IEC 62443 clause
 * text and source URLs from the instruments themselves. Those clauses are
 * reused here by key rather than copied, so the energy annotation and the
 * compliance report quote one clause one way, and a correction lands once.
 *
 * SOC 2, ISO 27001, PCI DSS and NIST SP 800-53 are cited by identifier only.
 * Their texts are licensed documents, and an auditor of those frameworks reads
 * `CC7.1` or `SI-10` without help.
 */
const CLAUSE_KEYS: Partial<Record<Framework, Record<string, ControlKey>>> = {
  nis2: {
    'Art.21(2)(a)': 'nis2-21-2-a',
    'Art.21(2)(b)': 'nis2-21-2-b',
    'Art.21(2)(d)': 'nis2-21-2-d',
    'Art.21(2)(e)': 'nis2-21-2-e',
    'Art.21(2)(f)': 'nis2-21-2-f',
    'Art.21(2)(h)': 'nis2-21-2-h',
    'Art.21(2)(i)': 'nis2-21-2-i',
    'Art.21(2)(j)': 'nis2-21-2-j',
    'Art.21(3)': 'nis2-21-3',
  },
  iec62443: {
    '62443-4-1 SVV-1': 'iec62443-svv1',
    '62443-4-2 CR 1.1': 'iec62443-cr1.1',
    '62443-4-2 CR 1.5': 'iec62443-cr1.5',
    '62443-4-2 CR 2.1': 'iec62443-cr2.1',
    '62443-4-2 CR 2.8': 'iec62443-cr2.8',
    '62443-4-2 CR 3.1': 'iec62443-cr3.1',
    '62443-4-2 CR 3.2': 'iec62443-cr3.2',
    '62443-4-2 CR 3.4': 'iec62443-cr3.4',
    '62443-4-2 CR 3.5': 'iec62443-cr3.5',
    '62443-4-2 CR 4.1': 'iec62443-cr4.1',
    '62443-4-2 CR 4.3': 'iec62443-cr4.3',
    '62443-4-2 CR 5.1': 'iec62443-cr5.1',
    '62443-4-2 CR 7.6': 'iec62443-cr7.6',
    '62443-4-2 CR 7.7': 'iec62443-cr7.7',
    '62443-4-2 CR 7.8': 'iec62443-cr7.8',
  },
};

export interface ControlClause {
  /** The clause as its instrument words it, with the requirement beside it. */
  ref: string;
  /** The instrument's own URL. */
  source: string;
}

/** The clause text for one identifier, or null where the crew holds none. */
export function clauseFor(framework: Framework, control: string): ControlClause | null {
  const key = CLAUSE_KEYS[framework]?.[control];
  if (!key) return null;
  const clause = CONTROLS[key];
  return clause ? { ref: clause.ref, source: clause.source } : null;
}

/** Every identifier a framework's clauses are written down for. */
export function clauseIdentifiers(framework: Framework): string[] {
  return Object.keys(CLAUSE_KEYS[framework] ?? {});
}



export interface MappedFinding {
  framework: Framework;
  controls: readonly string[];
  rationale: string;
  /** The CWE, rule id, or tool id the mapping matched. */
  matchedOn: string;
}

/** Maps one finding to the controls of each framework, preferring CWE, then rule id, then category, then tool. */
export function mapFinding(
  finding: { cwe?: string | null; ruleId?: string | null; category?: string | null; tool?: string | null },
  frameworks: readonly Framework[] = FRAMEWORKS,
): MappedFinding[] {
  const candidates = [finding.cwe, finding.ruleId, finding.category, finding.tool].filter(
    (candidate): candidate is string => typeof candidate === 'string' && candidate.trim() !== '',
  );

  for (const candidate of candidates) {
    const mapping = BY_KEY.get(normalizeMatchKey(candidate));
    if (!mapping) continue;
    return frameworks
      .map((framework) => ({
        framework,
        controls: mapping.controls[framework],
        rationale: mapping.rationale,
        matchedOn: mapping.key,
      }))
      .filter((mapped) => mapped.controls.length > 0);
  }

  return [];
}

/** The mapping an entry was found under, or null. Used by a report to say what it looked at. */
export function mappingFor(finding: {
  cwe?: string | null;
  ruleId?: string | null;
  category?: string | null;
  tool?: string | null;
}): ControlMapping | null {
  const candidates = [finding.cwe, finding.ruleId, finding.category, finding.tool].filter(
    (candidate): candidate is string => typeof candidate === 'string' && candidate.trim() !== '',
  );
  for (const candidate of candidates) {
    const mapping = BY_KEY.get(normalizeMatchKey(candidate));
    if (mapping) return mapping;
  }
  return null;
}
