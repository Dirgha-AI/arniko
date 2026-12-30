/**
 * What a scan was asked to prove, grouped by security capability.
 *
 * A report that counts scanners ("4 of 4 completed") can still be silent about
 * a whole capability: two secret scanners do not prove the code was analysed
 * for injection. Capabilities are the finite vocabulary a reader can compare
 * against a request, and every registered scanner is mapped to the
 * capabilities it contributes to.
 *
 * The mapping is data, checked by tests: a registered scanner with no
 * capability mapping is reported as `unsupported` rather than quietly omitted,
 * and a capability with no adapter (for example `malware`) stays in the list
 * so a request for it cannot be mistaken for a clean result.
 */

export const CAPABILITIES = [
  'sast',
  'secrets',
  'sca',
  'iac',
  'container',
  'llm',
  'supply_chain',
  'sbom',
  'license',
  'malware',
] as const;

export type CapabilityId = (typeof CAPABILITIES)[number];

export interface CapabilityDefinition {
  id: CapabilityId;
  title: string;
  /** Scanner ids from `src/scanners/index.ts` that contribute to this capability. */
  scanners: readonly string[];
  /** Required when the caller did not narrow the scan with `--tools`. */
  requiredByDefault: boolean;
}

export const CAPABILITY_DEFINITIONS: readonly CapabilityDefinition[] = [
  {
    id: 'sast',
    title: 'Static application security testing',
    scanners: ['opengrep', 'codeql', 'bandit', 'bearer', 'gosec', 'detekt', 'spotbugs'],
    requiredByDefault: true,
  },
  {
    id: 'secrets',
    title: 'Secret detection',
    scanners: ['trufflehog', 'betterleaks', 'arniko-secrets'],
    requiredByDefault: true,
  },
  {
    id: 'sca',
    title: 'Software composition analysis',
    scanners: ['trivy', 'grype', 'snyk', 'osv-scanner', 'owasp-dependency-check', 'dependencies'],
    requiredByDefault: true,
  },
  {
    id: 'iac',
    title: 'Infrastructure as code and custom checks',
    scanners: ['checkov', 'kics', 'arniko-iac', 'custom'],
    requiredByDefault: true,
  },
  {
    id: 'container',
    title: 'Container image scanning',
    scanners: ['trivy', 'grype', 'falco'],
    requiredByDefault: false,
  },
  {
    id: 'llm',
    title: 'LLM and agentic application security',
    scanners: [
      'garak',
      'llm-guard',
      'rebuff',
      'nemoGuardrails',
      'purpleLlama',
      'promptfoo',
      'vigil',
      'deepteam',
      'agentic-security',
      'indirect-injection',
      'tool-attestation',
      'owasp-llm-top10',
    ],
    requiredByDefault: false,
  },
  {
    id: 'supply_chain',
    title: 'Supply-chain integrity',
    scanners: ['socket', 'snyk', 'scorecard', 'slsa-model', 'dependencies', 'owasp-dependency-check'],
    requiredByDefault: false,
  },
  {
    id: 'sbom',
    title: 'Software bill of materials',
    scanners: ['syft'],
    requiredByDefault: false,
  },
  {
    id: 'license',
    title: 'Licence compliance',
    scanners: [],
    requiredByDefault: false,
  },
  {
    id: 'malware',
    title: 'Malware detection',
    scanners: [],
    requiredByDefault: false,
  },
];

const BY_ID = new Map(CAPABILITY_DEFINITIONS.map((definition) => [definition.id, definition]));

/** Every capability a scanner id contributes to, in registry order. */
export function capabilitiesForScanner(scannerId: string): CapabilityId[] {
  return CAPABILITY_DEFINITIONS.filter((definition) => definition.scanners.includes(scannerId)).map(
    (definition) => definition.id,
  );
}

/** The definition for a capability id, or undefined for an unknown id. */
export function capabilityDefinition(id: string): CapabilityDefinition | undefined {
  return BY_ID.get(id as CapabilityId);
}

/** Sorted scanner ids known to contribute to any capability. */
export function mappedScanners(): string[] {
  return [...new Set(CAPABILITY_DEFINITIONS.flatMap((definition) => definition.scanners))].sort();
}
