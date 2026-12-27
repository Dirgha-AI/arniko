/**
 * The clause tables the conformance annex reports against.
 *
 * Three instruments a regulated buyer asks about:
 *
 * - IEC 62443-4-2:2019 component requirements, plus 62443-4-1 clause 9 SVV-1
 *   for the security-requirements testing the same mapping table already cites;
 * - Regulation (EU) 2023/1230 (Machinery Regulation), Annex III points 1.1.9
 *   and 1.2.1 and the Annex IV Part A documentation items that carry them;
 * - Regulation (EU) 2024/2847 (Cyber Resilience Act), Article 14 reporting
 *   obligations, Annex I Part I product properties and Annex I Part II
 *   vulnerability handling requirements.
 *
 * A clause is one of three kinds, because a scanner's evidence bears on
 * different clauses in different ways:
 *
 * - `finding`: findings mapped to the clause are adverse evidence. An open
 *   finding (state `present`, `reachable` or `exploitable`) makes the clause
 *   `not_met`; a completed evidence capability with no open finding makes it
 *   `met`.
 * - `artefact`: the clause asks for an artefact this run produces (an SBOM, the
 *   scan coverage record). The artefact's presence and completeness decide it.
 * - `process`: the clause is a process, timing or design obligation no scanner
 *   in this run produces evidence for. It is always `not_evidenced`, with the
 *   reason written down.
 *
 * The IEC mapping keys are derived from `CONTROL_MAPPINGS` rather than copied,
 * so the compliance report and the annex cannot disagree about which finding
 * class bears on which 62443 clause. The Machinery and CRA tables use the same
 * key vocabulary (CWE, category, tool) and are checked against it by a test.
 */

import type { CapabilityId } from '../../capabilities/registry.js';
import { CONTROL_MAPPINGS, clauseFor } from '../control-mappings.js';

export type AnnexFramework = 'iec62443' | 'machinery' | 'cra';

export const ANNEX_FRAMEWORKS: readonly AnnexFramework[] = ['iec62443', 'machinery', 'cra'];

export const ANNEX_FRAMEWORK_LABELS: Record<AnnexFramework, string> = {
  iec62443: 'IEC 62443-4-2:2019 (and 4-1 clause 9)',
  machinery:
    'EU Machinery Regulation (EU) 2023/1230 — Annex III and Annex IV Part A (applies from 20 January 2027)',
  cra: 'Cyber Resilience Act (EU) 2024/2847 — Article 14 and Annex I (reporting obligations from 11 September 2026; the Regulation applies from 11 December 2027)',
};

export const ANNEX_FRAMEWORK_SOURCES: Record<AnnexFramework, string> = {
  iec62443: 'https://webstore.iec.ch/en/publication/34421',
  machinery: 'https://eur-lex.europa.eu/eli/reg/2023/1230/oj',
  cra: 'https://eur-lex.europa.eu/eli/reg/2024/2847/oj',
};

export type ClauseStatus = 'met' | 'not_met' | 'not_applicable' | 'not_evidenced';

export const CLAUSE_STATUSES: readonly ClauseStatus[] = [
  'met',
  'not_met',
  'not_applicable',
  'not_evidenced',
];

/** What each status means, written into both formats so a reader cannot guess. */
export const CLAUSE_STATUS_MEANING: Record<ClauseStatus, string> = {
  met: 'The evidence this run produces for the clause is present and complete, and no open finding (present, reachable or exploitable) maps to it. This is a statement about this run, not an assessment that the requirement is satisfied.',
  not_met:
    'At least one open finding (state present, reachable or exploitable) maps to the clause. The finding is listed with its id, rule and location.',
  not_applicable:
    'The clause has no subject in this run: for example, no container image was scanned or supplied.',
  not_evidenced:
    'This run does not hold the evidence needed to decide the clause: a scanner that produces evidence for it did not complete or was not requested, a mapped finding has state unknown, a required artefact is absent or incomplete, or no scanner produces evidence for the clause.',
};

export type ClauseKind = 'finding' | 'artefact' | 'process';

export type ArtefactKind = 'sbom' | 'scan_coverage';

export interface AnnexClauseDefinition {
  /** The clause identifier as the instrument words it. */
  id: string;
  /** The requirement in one line. */
  title: string;
  /** The instrument's own URL. */
  source: string;
  kind: ClauseKind;
  /** Capabilities whose scanners produce evidence for a `finding` clause. */
  capabilities: readonly CapabilityId[];
  /** Mapping keys (CWE, category or tool) whose findings bear on the clause. */
  mappingKeys: readonly string[];
  /** Which artefact an `artefact` clause needs. */
  artefact?: ArtefactKind;
  /** An artefact a `finding` clause also needs before it can be met. */
  requiresArtefact?: ArtefactKind;
  /** Why a `process` clause cannot be evidenced by a scanner. */
  reason?: string;
  /** Why the mapped finding classes bear on the clause. */
  rationale: string;
}

const IEC_SOURCE = ANNEX_FRAMEWORK_SOURCES.iec62443;
const IEC_41_SOURCE = 'https://webstore.iec.ch/en/publication/33615';
const MACHINERY_SOURCE = ANNEX_FRAMEWORK_SOURCES.machinery;
const CRA_SOURCE = ANNEX_FRAMEWORK_SOURCES.cra;

/** The mapping keys the existing control table knows, for the shared key sets. */
const ALL_FINDING_KEYS: readonly string[] = CONTROL_MAPPINGS.map((mapping) => mapping.key);

const INJECTION_KEYS = [
  'CWE-22',
  'CWE-78',
  'CWE-79',
  'CWE-89',
  'CWE-94',
  'CWE-95',
  'CWE-352',
  'CWE-434',
  'CWE-502',
  'CWE-918',
] as const;

const AUTH_KEYS = [
  'CWE-259',
  'CWE-287',
  'CWE-306',
  'CWE-352',
  'CWE-798',
  'CWE-862',
  'CWE-863',
  'secret',
  'betterleaks',
  'trufflehog',
] as const;

const CONFIDENTIALITY_KEYS = [
  'CWE-200',
  'CWE-312',
  'CWE-319',
  'CWE-532',
  'secret',
  'betterleaks',
  'trufflehog',
] as const;

const INTEGRITY_KEYS = ['CWE-494', 'CWE-506', 'CWE-312', 'CWE-319', 'CWE-327', 'CWE-328'] as const;

const VULNERABLE_COMPONENT_KEYS = [
  'CWE-937',
  'CWE-1035',
  'CWE-1104',
  'CWE-1395',
  'vulnerability',
  'grype',
] as const;

/** Tool keys for static-analysis scanners: a finding with no CWE still bears on these clauses. */
const SAST_TOOL_KEYS = ['opengrep', 'bearer', 'bandit', 'eslint-security'] as const;

const MALICIOUS_ATTEMPT_KEYS = [
  ...INJECTION_KEYS,
  ...AUTH_KEYS,
  ...VULNERABLE_COMPONENT_KEYS,
  ...SAST_TOOL_KEYS,
] as const;

const LOGGING_KEYS = ['CWE-117', 'CWE-532'] as const;

const CONFIGURATION_KEYS = ['misconfiguration'] as const;

/** The IEC 62443 clauses, in clause order. Mapping keys and sources are derived. */
interface IecClauseSeed {
  id: string;
  title: string;
  capabilities: readonly CapabilityId[];
  rationale: string;
  source?: string;
}

const IEC_CLAUSE_SEEDS: readonly IecClauseSeed[] = [
  {
    id: '62443-4-1 SVV-1',
    title: 'Security requirements testing (62443-4-1 clause 9)',
    capabilities: ['sast'],
    rationale:
      'Static analysis findings are the security-requirements testing evidence this clause names.',
    source: IEC_41_SOURCE,
  },
  {
    id: '62443-4-2 CR 1.1',
    title: 'Human user identification and authentication',
    capabilities: ['sast'],
    rationale: 'Improper authentication and missing authentication findings bear on how human users are identified.',
  },
  {
    id: '62443-4-2 CR 1.5',
    title: 'Authenticator management',
    capabilities: ['secrets', 'sast'],
    rationale: 'Exposed and hard-coded credentials are authenticators that cannot be managed or rotated.',
  },
  {
    id: '62443-4-2 CR 2.1',
    title: 'Authorization enforcement',
    capabilities: ['sast'],
    rationale: 'Missing or incorrect authorisation checks and cross-site request forgery bear on authorisation enforcement.',
  },
  {
    id: '62443-4-2 CR 2.8',
    title: 'Auditable events',
    capabilities: ['sast'],
    rationale: 'Log injection and sensitive data written to logs bear on the integrity of audit records.',
  },
  {
    id: '62443-4-2 CR 3.1',
    title: 'Communication integrity',
    capabilities: ['sast'],
    rationale: 'Cleartext transmission findings bear on whether communications are protected in transit.',
  },
  {
    id: '62443-4-2 CR 3.2',
    title: 'Protection from malicious code',
    capabilities: ['sast', 'supply_chain'],
    rationale: 'Embedded malicious code and code fetched without an integrity check are the classes this clause names.',
  },
  {
    id: '62443-4-2 CR 3.4',
    title: 'Software and information integrity',
    capabilities: ['sast', 'supply_chain'],
    rationale: 'Integrity findings on code and data bear on whether software and information are protected from modification.',
  },
  {
    id: '62443-4-2 CR 3.5',
    title: 'Input validation',
    capabilities: ['sast'],
    rationale: 'Injection and deserialisation findings are the input-handling classes this clause names.',
  },
  {
    id: '62443-4-2 CR 4.1',
    title: 'Information confidentiality',
    capabilities: ['sast', 'secrets'],
    rationale: 'Information exposure, cleartext storage and exposed secrets bear on the confidentiality of information.',
  },
  {
    id: '62443-4-2 CR 4.3',
    title: 'Use of cryptography',
    capabilities: ['sast'],
    rationale: 'Weak algorithms, weak hashes and predictable values bear on the cryptography the component uses.',
  },
  {
    id: '62443-4-2 CR 5.1',
    title: 'Network segmentation',
    capabilities: ['sast', 'iac'],
    rationale: 'Server-side request forgery and network configuration findings bear on the boundary between network zones.',
  },
  {
    id: '62443-4-2 CR 7.6',
    title: 'Network and security configuration settings',
    capabilities: ['iac', 'container'],
    rationale: 'Configuration findings are deviations from the security configuration settings this clause names.',
  },
  {
    id: '62443-4-2 CR 7.7',
    title: 'Least functionality',
    capabilities: ['iac', 'container'],
    rationale: 'Configuration findings that enable unneeded services or access bear on least functionality.',
  },
  {
    id: '62443-4-2 CR 7.8',
    title: 'Control system component inventory',
    capabilities: ['sca'],
    rationale: 'Vulnerable-component findings and the SBOM bear on whether the component inventory is known and tracked.',
  },
];

function iecMappingKeys(clauseId: string): string[] {
  return CONTROL_MAPPINGS.filter((mapping) => mapping.controls.iec62443.includes(clauseId)).map(
    (mapping) => mapping.key,
  );
}

const IEC_CLAUSES: readonly AnnexClauseDefinition[] = IEC_CLAUSE_SEEDS.map((seed) => ({
  id: seed.id,
  title: seed.title,
  source: clauseFor('iec62443', seed.id)?.source ?? seed.source ?? IEC_SOURCE,
  kind: 'finding',
  capabilities: seed.capabilities,
  mappingKeys: iecMappingKeys(seed.id),
  ...(seed.id === '62443-4-2 CR 7.8' ? { requiresArtefact: 'sbom' as const } : {}),
  rationale: seed.rationale,
}));

const MACHINERY_CLAUSES: readonly AnnexClauseDefinition[] = [
  {
    id: 'MR Annex III 1.1.9(1)',
    title: 'Connection of another device or remote device must not lead to a hazardous situation',
    source: MACHINERY_SOURCE,
    kind: 'finding',
    capabilities: ['sast'],
    mappingKeys: INJECTION_KEYS,
    rationale:
      'Injection findings are evidence that a connection or remote input could alter the software behaviour.',
  },
  {
    id: 'MR Annex III 1.1.9(2)',
    title:
      'Hardware component transmitting signal or data protected against corruption; evidence of intervention collected',
    source: MACHINERY_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'No scanner in this run produces evidence about hardware protection or hardware intervention logging.',
    rationale: 'Hardware protection is outside what a software scan reads.',
  },
  {
    id: 'MR Annex III 1.1.9(3)',
    title:
      'Software and data critical for compliance identified and protected against accidental or intentional corruption',
    source: MACHINERY_SOURCE,
    kind: 'finding',
    capabilities: ['sast', 'supply_chain'],
    mappingKeys: INTEGRITY_KEYS,
    rationale:
      'Integrity, malicious-code and weak-cryptography findings bear on whether safety-critical software and data are protected against corruption.',
  },
  {
    id: 'MR Annex III 1.1.9(4)',
    title:
      'Identify the software installed necessary for safe operation and provide that information at all times',
    source: MACHINERY_SOURCE,
    kind: 'artefact',
    capabilities: ['sbom'],
    mappingKeys: [],
    artefact: 'sbom',
    rationale: 'The SBOM is the machine-readable identification of the installed software.',
  },
  {
    id: 'MR Annex III 1.1.9(5)',
    title:
      'Collect evidence of legitimate or illegitimate intervention in software or modification of software or configuration',
    source: MACHINERY_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'No scanner in this run produces runtime evidence of software or configuration interventions.',
    rationale: 'Intervention logging is a runtime control a static scan does not observe.',
  },
  {
    id: 'MR Annex III 1.2.1(a)',
    title:
      'Control systems withstand intended and unintended external influences, including reasonably foreseeable malicious attempts from third parties',
    source: MACHINERY_SOURCE,
    kind: 'finding',
    capabilities: ['sast', 'secrets', 'sca'],
    mappingKeys: MALICIOUS_ATTEMPT_KEYS,
    rationale:
      'Injection, authentication, credential and vulnerable-component findings are evidence of ways a third party could influence the control system.',
  },
  {
    id: 'MR Annex III 1.2.1(d)',
    title:
      'Safety limits established as part of the risk assessment; no modifications to settings or rules that could lead to hazardous situations',
    source: MACHINERY_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'No scanner in this run produces evidence about safety-function limits or the controls on setting changes.',
    rationale: 'Safety limits are a design and risk-assessment property, not a scanner finding.',
  },
  {
    id: 'MR Annex III 1.2.1(f)',
    title: 'Tracing log of interventions and safety software versions enabled for five years',
    source: MACHINERY_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'No scanner in this run produces evidence about the tracing log or its five-year retention.',
    rationale: 'The tracing log is a runtime record the scanner does not read.',
  },
  {
    id: 'MR Annex III 1.2.1 self-evolving',
    title:
      'Self-evolving behaviour or logic: defined task and movement space, decision data retained one year, inherent safety correctable',
    source: MACHINERY_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'The scanner cannot determine whether the product has self-evolving behaviour or logic, and does not produce evidence about its runtime limits.',
    rationale: 'Self-evolving behaviour is a runtime property the scanner cannot observe.',
  },
  {
    id: 'MR Annex III 1.2.1 wireless',
    title: 'Wireless control: failure of communication or connection must not lead to a hazardous situation',
    source: MACHINERY_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'The scanner cannot determine whether the product uses wireless control, and does not produce evidence about wireless failure behaviour.',
    rationale: 'Wireless failure behaviour is a runtime property the scanner cannot observe.',
  },
  {
    id: 'MR Annex IV Part A (b)',
    title: 'Documentation on risk assessment demonstrating the procedure carried out',
    source: MACHINERY_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'The scanner does not produce the risk assessment; its findings and coverage record are inputs to it.',
    rationale: 'The risk assessment is a manufacturer document, not a scanner output.',
  },
  {
    id: 'MR Annex IV Part A (m)',
    title:
      'Source code or programming logic of safety-related software available to authorities on reasoned request',
    source: MACHINERY_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'The scanner reads the source tree; it does not evidence the retention or production of the source to an authority.',
    rationale: 'Producing source to an authority is a process obligation.',
  },
  {
    id: 'MR Annex IV Part A (n)',
    title:
      'Sensor-fed, remotely driven or autonomous machines: description of characteristics, capabilities, limitations, data, development, testing and validation',
    source: MACHINERY_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'The scanner does not produce the description of system characteristics, capabilities or limitations.',
    rationale: 'The system description is a manufacturer document, not a scanner output.',
  },
];

const CRA_CLAUSES: readonly AnnexClauseDefinition[] = [
  // Article 14 — reporting obligations of manufacturers.
  {
    id: 'CRA Art. 14(1)',
    title:
      'Notify an actively exploited vulnerability to the CSIRT and ENISA through the single reporting platform',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'Process obligation: the scanner finding record is the input to a notification, but the scanner does not notify a CSIRT or ENISA.',
    rationale: 'Notification is a manufacturer act, not a scanner output.',
  },
  {
    id: 'CRA Art. 14(2)(a)',
    title: 'Early warning within 24 hours of becoming aware of an actively exploited vulnerability',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'Process and timing obligation: the scanner records when it ran, not when the manufacturer became aware or whether a warning was sent.',
    rationale: 'The 24-hour clock is a manufacturer process the scanner does not observe.',
  },
  {
    id: 'CRA Art. 14(2)(b)',
    title: 'Vulnerability notification within 72 hours',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'Process and timing obligation: the scanner does not send or time the notification.',
    rationale: 'Notification is a manufacturer act, not a scanner output.',
  },
  {
    id: 'CRA Art. 14(2)(c)',
    title: 'Final report within 14 days after a corrective or mitigating measure is available',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'Process and timing obligation: the scanner does not produce or submit the final report.',
    rationale: 'The final report is a manufacturer document, not a scanner output.',
  },
  {
    id: 'CRA Art. 14(3)',
    title:
      'Notify a severe incident having an impact on product security to the CSIRT and ENISA through the single reporting platform',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'Process obligation: the scanner does not detect or report severe incidents.',
    rationale: 'Incident reporting is a manufacturer process the scanner does not observe.',
  },
  {
    id: 'CRA Art. 14(4)(a)',
    title: 'Severe incident early warning within 24 hours of becoming aware',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'Process and timing obligation: the scanner does not send an early warning.',
    rationale: 'The 24-hour clock is a manufacturer process the scanner does not observe.',
  },
  {
    id: 'CRA Art. 14(4)(b)',
    title: 'Severe incident notification within 72 hours of becoming aware',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'Process and timing obligation: the scanner does not send an incident notification.',
    rationale: 'Incident notification is a manufacturer act, not a scanner output.',
  },
  {
    id: 'CRA Art. 14(4)(c)',
    title: 'Severe incident final report within one month after the incident notification',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'Process and timing obligation: the scanner does not produce or submit the final report.',
    rationale: 'The final report is a manufacturer document, not a scanner output.',
  },
  // Annex I Part I — essential cybersecurity requirements.
  {
    id: 'CRA Annex I Part I(1)',
    title: 'Appropriate level of cybersecurity based on the risks',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'The scanner does not perform the cybersecurity risk assessment; its findings and coverage record are inputs to it.',
    rationale: 'The risk assessment is a manufacturer document, not a scanner output.',
  },
  {
    id: 'CRA Annex I Part I(2)(a)',
    title: 'Made available on the market without known exploitable vulnerabilities',
    source: CRA_SOURCE,
    kind: 'finding',
    capabilities: ['sast', 'secrets', 'sca', 'iac', 'container'],
    mappingKeys: ALL_FINDING_KEYS,
    rationale:
      'Every open finding is a known weakness in the product; the scanner finding set is the evidence this clause bears on.',
  },
  {
    id: 'CRA Annex I Part I(2)(b)',
    title: 'Secure by default configuration, including the ability to reset to the original state',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'No scanner in this run produces evidence about the default configuration or the reset capability.',
    rationale: 'The default configuration is a product property a source scan does not measure.',
  },
  {
    id: 'CRA Annex I Part I(2)(c)',
    title:
      'Vulnerabilities can be addressed through security updates, including automatic updates where applicable',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'No scanner in this run produces evidence about the update mechanism or its automatic installation.',
    rationale: 'The update mechanism is a product property a source scan does not measure.',
  },
  {
    id: 'CRA Annex I Part I(2)(d)',
    title:
      'Protection from unauthorised access by appropriate control mechanisms, including authentication, identity or access management',
    source: CRA_SOURCE,
    kind: 'finding',
    capabilities: ['sast', 'secrets'],
    mappingKeys: AUTH_KEYS,
    rationale:
      'Authentication, authorisation and credential findings are the evidence this clause bears on.',
  },
  {
    id: 'CRA Annex I Part I(2)(e)',
    title: 'Protect the confidentiality of stored, transmitted or otherwise processed data',
    source: CRA_SOURCE,
    kind: 'finding',
    capabilities: ['sast', 'secrets'],
    mappingKeys: CONFIDENTIALITY_KEYS,
    rationale:
      'Information exposure, cleartext storage and transmission findings bear on the confidentiality of data.',
  },
  {
    id: 'CRA Annex I Part I(2)(f)',
    title:
      'Protect the integrity of stored, transmitted or otherwise processed data, commands, programs and configuration',
    source: CRA_SOURCE,
    kind: 'finding',
    capabilities: ['sast', 'supply_chain'],
    mappingKeys: INTEGRITY_KEYS,
    rationale:
      'Integrity, malicious-code and weak-cryptography findings bear on the integrity of data, commands, programs and configuration.',
  },
  {
    id: 'CRA Annex I Part I(2)(g)',
    title: 'Process only data that are adequate, relevant and limited to what is necessary (data minimisation)',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'No scanner in this run produces evidence about data minimisation.',
    rationale: 'Data minimisation is a design property a source scan does not measure.',
  },
  {
    id: 'CRA Annex I Part I(2)(h)',
    title:
      'Protect the availability of essential and basic functions, including resilience and mitigation against denial-of-service attacks',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'No scanner in this run produces evidence about availability or denial-of-service resilience.',
    rationale: 'Availability is a runtime property a source scan does not measure.',
  },
  {
    id: 'CRA Annex I Part I(2)(i)',
    title:
      'Minimise the negative impact on the availability of services provided by other devices or networks',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'No scanner in this run produces evidence about the product impact on other devices or networks.',
    rationale: 'Impact on other devices is a runtime property a source scan does not measure.',
  },
  {
    id: 'CRA Annex I Part I(2)(j)',
    title: 'Limit attack surfaces, including external interfaces',
    source: CRA_SOURCE,
    kind: 'finding',
    capabilities: ['sast', 'iac', 'container'],
    mappingKeys: [...INJECTION_KEYS, ...CONFIGURATION_KEYS],
    rationale:
      'Injection findings and configuration findings that expose services bear on the attack surface.',
  },
  {
    id: 'CRA Annex I Part I(2)(k)',
    title:
      'Reduce the impact of an incident using appropriate exploitation mitigation mechanisms and techniques',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'No scanner in this run produces evidence about exploitation mitigation mechanisms.',
    rationale: 'Exploitation mitigation is a runtime property a source scan does not measure.',
  },
  {
    id: 'CRA Annex I Part I(2)(l)',
    title:
      'Provide security-related information by recording and monitoring relevant internal activity, with an opt-out mechanism for the user',
    source: CRA_SOURCE,
    kind: 'finding',
    capabilities: ['sast'],
    mappingKeys: LOGGING_KEYS,
    rationale: 'Log injection and sensitive data written to logs bear on the integrity of recorded activity.',
  },
  {
    id: 'CRA Annex I Part I(2)(m)',
    title:
      'Provide the possibility for users to securely and easily remove all data and settings on a permanent basis',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'No scanner in this run produces evidence about data and settings removal.',
    rationale: 'Data removal is a product feature a source scan does not measure.',
  },
  // Annex I Part II — vulnerability handling requirements.
  {
    id: 'CRA Annex I Part II(1)',
    title:
      'Identify and document vulnerabilities and components, including an SBOM in a commonly used and machine-readable format',
    source: CRA_SOURCE,
    kind: 'artefact',
    capabilities: ['sbom', 'sca'],
    mappingKeys: [],
    artefact: 'sbom',
    rationale: 'The SBOM documents the components; the scan findings document the vulnerabilities.',
  },
  {
    id: 'CRA Annex I Part II(2)',
    title:
      'Address and remediate vulnerabilities without delay, including by providing security updates',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'The scanner reports open findings and fix suggestions; it does not evidence that remediation happened or its timing.',
    rationale: 'Remediation is a manufacturer process the scanner does not observe.',
  },
  {
    id: 'CRA Annex I Part II(3)',
    title: 'Apply effective and regular tests and reviews of the security of the product',
    source: CRA_SOURCE,
    kind: 'artefact',
    capabilities: ['sast', 'secrets', 'sca', 'iac', 'container'],
    mappingKeys: [],
    artefact: 'scan_coverage',
    rationale:
      'This scan is one security test; the scan record evidences that it ran and what it covered.',
  },
  {
    id: 'CRA Annex I Part II(4)',
    title:
      'Once a security update is available, share and publicly disclose information about fixed vulnerabilities',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'Process obligation: the scanner does not publish advisories or disclose fixed vulnerabilities.',
    rationale: 'Public disclosure is a manufacturer act, not a scanner output.',
  },
  {
    id: 'CRA Annex I Part II(5)',
    title: 'Put in place and enforce a policy on coordinated vulnerability disclosure',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'Process obligation: the scanner does not hold or enforce a coordinated vulnerability disclosure policy.',
    rationale: 'A disclosure policy is a manufacturer document, not a scanner output.',
  },
  {
    id: 'CRA Annex I Part II(6)',
    title:
      'Facilitate the sharing of information about potential vulnerabilities, including a contact address',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason:
      'Process obligation: the scanner does not provide a vulnerability reporting contact or sharing process.',
    rationale: 'A reporting contact is a manufacturer process, not a scanner output.',
  },
  {
    id: 'CRA Annex I Part II(7)',
    title:
      'Provide mechanisms to securely distribute updates, including automatically where applicable',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'Process obligation: the scanner does not distribute updates.',
    rationale: 'Update distribution is a manufacturer process, not a scanner output.',
  },
  {
    id: 'CRA Annex I Part II(8)',
    title:
      'Disseminate security updates without delay and free of charge, accompanied by advisory messages',
    source: CRA_SOURCE,
    kind: 'process',
    capabilities: [],
    mappingKeys: [],
    reason: 'Process obligation: the scanner does not disseminate security updates or advisories.',
    rationale: 'Update dissemination is a manufacturer process, not a scanner output.',
  },
];

export const ANNEX_CLAUSES: Record<AnnexFramework, readonly AnnexClauseDefinition[]> = {
  iec62443: IEC_CLAUSES,
  machinery: MACHINERY_CLAUSES,
  cra: CRA_CLAUSES,
};

/** Every mapping key the annex tables use, for the test that holds them to the control table. */
export function annexMappingKeys(): string[] {
  return [...new Set(Object.values(ANNEX_CLAUSES).flatMap((clauses) => clauses.flatMap((clause) => clause.mappingKeys)))].sort();
}

/** The clause definitions for one framework, in clause order. */
export function clausesFor(framework: AnnexFramework): readonly AnnexClauseDefinition[] {
  return ANNEX_CLAUSES[framework];
}
