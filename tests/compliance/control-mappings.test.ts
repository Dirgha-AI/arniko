/**
 * Control mappings: a known finding must reach a known control, and the map
 * must stay inside the identifier formats of the frameworks it claims.
 */

import { describe, expect, it } from 'vitest';
import {
  CONTROL_MAPPINGS,
  FRAMEWORKS,
  controlsFor,
  mapFinding,
  normalizeMatchKey,
} from '../../src/compliance/control-mappings.js';
import { SarifExporter } from '../../src/exporters/sarif.js';
import type { ScanResult } from '../../src/types/index.js';

const CONTROL_FORMATS = {
  soc2: /^CC\d\.\d$/,
  iso27001: /^A\.\d+\.\d+$/,
  'pci-dss': /^\d+(\.\d+){1,2}$/,
  nis2: /^Art\.\d+\(\d+\)(\([a-z]\))?$/,
  iec62443: /^62443-4-[12] (CR \d+\.\d+|SVV-\d+)$/,
  'nist800-53': /^[A-Z]{2}-\d+$/,
} as const;

describe('control mappings', () => {
  it('maps SQL injection to the PCI DSS injection requirement and ISO secure coding', () => {
    expect(controlsFor('CWE-89', 'pci-dss')).toContain('6.2.4');
    expect(controlsFor('CWE-89', 'iso27001')).toContain('A.8.28');
    expect(controlsFor('CWE-89', 'soc2')).toContain('CC7.1');
  });

  it('maps hard-coded credentials to the authentication controls', () => {
    expect(controlsFor('CWE-798', 'soc2')).toEqual(['CC6.1', 'CC6.8']);
    expect(controlsFor('CWE-798', 'iso27001')).toContain('A.8.5');
    expect(controlsFor('CWE-798', 'pci-dss')).toContain('8.3.1');
  });

  it('maps vulnerable dependencies to vulnerability management', () => {
    expect(controlsFor('CWE-937', 'iso27001')).toEqual(['A.8.8']);
    expect(controlsFor('CWE-937', 'pci-dss')).toEqual(['6.3.3']);
  });

  it('accepts a CWE id in any casing and spacing', () => {
    expect(normalizeMatchKey('cwe-89')).toBe('CWE-89');
    expect(normalizeMatchKey('cwe89')).toBe('CWE-89');
    expect(controlsFor('cwe-89', 'pci-dss')).toContain('6.2.4');
  });

  it('accepts the CWE string opengrep emits, which carries the weakness title', () => {
    const opengrepCwe = 'CWE-798: Use of Hard-coded Credentials';
    expect(normalizeMatchKey(opengrepCwe)).toBe('CWE-798');
    expect(controlsFor(opengrepCwe, 'soc2')).toEqual(['CC6.1', 'CC6.8']);
  });

  it('maps a whole finding across every framework, with the rationale that matched', () => {
    const mapped = mapFinding({ cwe: 'CWE-89', tool: 'opengrep' });
    expect(mapped.map((entry) => entry.framework)).toEqual([...FRAMEWORKS]);
    expect(mapped.every((entry) => entry.matchedOn === 'CWE-89')).toBe(true);
    expect(mapped.every((entry) => entry.rationale.length > 20)).toBe(true);
  });

  it('falls back to the tool when a finding carries no CWE', () => {
    const mapped = mapFinding({ tool: 'trufflehog' });
    expect(mapped.find((entry) => entry.framework === 'pci-dss')?.controls).toContain('8.3.1');
    expect(mapped[0]?.matchedOn).toBe('trufflehog');
  });

  it('sorts a mixed scanner’s findings by class, not by tool', () => {
    // Trivy reports vulnerabilities, exposed secrets, and misconfigurations under
    // one tool id, so the class on the finding decides the controls.
    const vulnerability = mapFinding({ tool: 'trivy', category: 'vulnerability' });
    expect(vulnerability.find((entry) => entry.framework === 'iso27001')?.controls).toEqual(['A.8.8']);
    expect(vulnerability.find((entry) => entry.framework === 'pci-dss')?.controls).toEqual(['6.3.3']);
    expect(vulnerability.find((entry) => entry.framework === 'soc2')?.controls).toEqual(['CC7.1']);

    const secret = mapFinding({ tool: 'trivy', category: 'secret' });
    expect(secret.find((entry) => entry.framework === 'pci-dss')?.controls).toEqual(['8.3.1']);
    expect(secret.flatMap((entry) => entry.controls)).not.toContain('6.3.3');

    const misconfiguration = mapFinding({ tool: 'trivy', category: 'misconfiguration' });
    expect(misconfiguration.find((entry) => entry.framework === 'iso27001')?.controls).toEqual(['A.8.9']);
    expect(misconfiguration.find((entry) => entry.framework === 'pci-dss')?.controls).toEqual(['2.2']);
    expect(misconfiguration.flatMap((entry) => entry.controls)).not.toContain('6.3.3');
  });

  it('leaves a finding with no CWE and no class unmapped rather than guessing', () => {
    expect(mapFinding({ tool: 'trivy' })).toEqual([]);
    expect(mapFinding({ tool: 'trivy', cwe: 'CWE-798' }).find((entry) => entry.framework === 'pci-dss')?.controls).toEqual([
      '8.3.1',
    ]);
  });

  it('returns nothing for an unmapped finding instead of guessing a control', () => {
    expect(mapFinding({ cwe: 'CWE-9999', tool: 'custom' })).toEqual([]);
    expect(mapFinding({})).toEqual([]);
    expect(controlsFor('CWE-9999', 'soc2')).toEqual([]);
  });

  it('keeps every control identifier inside its framework’s format', () => {
    const seen = new Set<string>();
    for (const mapping of CONTROL_MAPPINGS) {
      expect(seen.has(mapping.key), `duplicate mapping key ${mapping.key}`).toBe(false);
      seen.add(mapping.key);
      expect(['cwe', 'rule', 'category', 'tool']).toContain(mapping.kind);
      expect(mapping.rationale.length).toBeGreaterThan(20);

      const frameworksWithControls = FRAMEWORKS.filter((framework) => mapping.controls[framework].length > 0);
      expect(frameworksWithControls.length).toBeGreaterThan(0);

      for (const framework of FRAMEWORKS) {
        for (const control of mapping.controls[framework]) {
          expect(control, `${mapping.key} ${framework}`).toMatch(CONTROL_FORMATS[framework]);
        }
      }
    }
  });

  it('names every CWE mapping with a CWE id, and every non-CWE mapping with an id', () => {
    for (const mapping of CONTROL_MAPPINGS) {
      if (mapping.kind === 'cwe') expect(mapping.key).toMatch(/^CWE-\d+$/);
      else expect(mapping.key).toBe(mapping.key.toLowerCase());
    }
  });
});

describe('SARIF rule identity', () => {
  const scanWith = (findings: ScanResult['findings']): ScanResult => ({
    scanId: 'scan-rules',
    status: 'completed',
    tool: 'opengrep',
    target: { type: 'codebase', identifier: '/tmp/repo' },
    findings,
    startedAt: new Date('2026-01-02T00:00:00.000Z'),
  });

  it('keeps one rule per distinct rule id instead of collapsing on a shared prefix', () => {
    const sarif = SarifExporter.export([
      scanWith([
        {
          id: 'python.lang.security.audit.subprocess-shell-true',
          tool: 'opengrep',
          severity: 'high',
          title: 'shell=True',
          description: 'subprocess called with shell=True',
        },
        {
          id: 'python.lang.security.audit.weak-hash',
          tool: 'opengrep',
          severity: 'medium',
          title: 'weak hash',
          description: 'md5 used',
        },
      ]),
    ]);

    const rules = sarif.runs[0]?.tool.driver.rules ?? [];
    expect(rules).toHaveLength(2);
    expect(new Set(rules.map((rule) => rule.id)).size).toBe(2);
    expect(sarif.runs[0]?.results.map((result) => result.ruleId)).toEqual(rules.map((rule) => rule.id));
  });

  it('builds a usable help link from a CWE that carries its title', () => {
    const sarif = SarifExporter.export([
      scanWith([
        {
          id: 'f1',
          tool: 'opengrep',
          severity: 'high',
          title: 'Hard-coded credentials',
          description: 'secret in source',
          cwe: 'CWE-798: Use of Hard-coded Credentials',
        },
      ]),
    ]);

    expect(sarif.runs[0]?.tool.driver.rules[0]?.helpUri).toBe('https://cwe.mitre.org/data/definitions/798.html');
  });

  it('keeps controls per result when one CWE rule is shared by different classes', () => {
    const sarif = SarifExporter.export([
      scanWith([
        {
          id: 'CVE-2024-0001',
          tool: 'trivy',
          severity: 'high',
          title: 'ReDoS in a dependency',
          description: 'advisory without a mapping of its own',
          cwe: 'CWE-1333',
          category: 'vulnerability',
        },
        {
          id: 'python.lang.security.audit.redos',
          tool: 'opengrep',
          severity: 'medium',
          title: 'ReDoS in source',
          description: 'regex with nested quantifiers',
          cwe: 'CWE-1333',
        },
      ]),
    ]);

    const run = sarif.runs[0];
    expect(run?.tool.driver.rules).toHaveLength(1);
    // The two findings map to different controls, so the shared rule claims none.
    expect(run?.tool.driver.rules[0]?.properties?.compliance).toBeUndefined();

    const [trivyResult, opengrepResult] = run?.results ?? [];
    expect(trivyResult?.properties?.['compliance']).toEqual({
      soc2: ['CC7.1'],
      iso27001: ['A.8.8'],
      'pci-dss': ['6.3.3'],
      nis2: ['Art.21(2)(d)', 'Art.21(3)'],
      iec62443: ['62443-4-2 CR 7.8'],
      'nist800-53': ['RA-5', 'SI-2'],
    });
    expect(opengrepResult?.properties?.['compliance']).toEqual({
      soc2: ['CC7.1', 'CC8.1'],
      iso27001: ['A.8.28'],
      'pci-dss': ['6.2.4'],
      nis2: ['Art.21(2)(e)'],
      iec62443: ['62443-4-1 SVV-1'],
      'nist800-53': ['SA-11', 'SI-10'],
    });
  });

  it('fingerprints findings whose text is not Latin-1', () => {
    const sarif = SarifExporter.export([
      scanWith([
        {
          id: 'f2',
          tool: 'trivy',
          severity: 'high',
          title: 'Ünïcodé — 描述',
          description: 'escription with an em dash — and CJK 説明',
          category: 'vulnerability',
        },
      ]),
    ]);

    const fingerprint = sarif.runs[0]?.results[0]?.fingerprints?.['arniko/v1'];
    expect(typeof fingerprint).toBe('string');
    expect(Buffer.from(fingerprint ?? '', 'base64').toString('utf8')).toBe(
      'Ünïcodé — 描述escription with an em dash — and CJK 説明',
    );
  });
});

describe('control mappings in SARIF output', () => {
  it('maps a Trivy package CVE that carries no CWE to vulnerability management', () => {
    const scanResults: ScanResult[] = [
      {
        scanId: 'scan-trivy-cve',
        status: 'completed',
        tool: 'trivy',
        target: { type: 'container', identifier: 'alpine:3.20' },
        findings: [
          {
            id: 'CVE-2021-44228',
            tool: 'trivy',
            severity: 'critical',
            title: 'CVE-2021-44228',
            description: 'Remote code execution in log4j-core',
            category: 'vulnerability',
            metadata: { vulnerabilityId: 'CVE-2021-44228', pkgName: 'log4j-core' },
          },
        ],
        startedAt: new Date('2026-01-02T00:00:00.000Z'),
      },
    ];

    const rule = SarifExporter.export(scanResults).runs[0]?.tool.driver.rules[0];
    expect(rule?.properties?.compliance).toEqual({
      soc2: ['CC7.1'],
      iso27001: ['A.8.8'],
      'pci-dss': ['6.3.3'],
      nis2: ['Art.21(2)(d)', 'Art.21(3)'],
      iec62443: ['62443-4-2 CR 7.8'],
      'nist800-53': ['RA-5', 'SI-2'],
    });
  });

  it('attaches mapped controls to the rule that a finding produced', () => {
    const scanResults: ScanResult[] = [
      {
        scanId: 'scan-controls',
        status: 'completed',
        tool: 'opengrep',
        target: { type: 'codebase', identifier: '/tmp/repo' },
        findings: [
          {
            id: 'finding-1',
            tool: 'opengrep',
            severity: 'high',
            title: 'SQL injection',
            description: 'User input concatenated into a query',
            cwe: 'CWE-89',
            location: { file: 'src/db.ts', line: 12 },
          },
        ],
        startedAt: new Date('2026-01-02T00:00:00.000Z'),
      },
    ];

    const sarif = SarifExporter.export(scanResults);
    const rule = sarif.runs[0]?.tool.driver.rules[0];
    expect(rule?.id).toBe('CWE-89');
    expect(rule?.properties?.compliance).toEqual({
      soc2: ['CC7.1', 'CC8.1'],
      iso27001: ['A.8.28', 'A.8.26'],
      'pci-dss': ['6.2.4', '6.4.1'],
      nis2: ['Art.21(2)(e)'],
      iec62443: ['62443-4-2 CR 3.5'],
      'nist800-53': ['SI-10'],    });
  });

  it('names the driver when exporting a scan the CLI assembled', () => {
    const sarif = SarifExporter.export(
      [
        {
          scanId: 'cli',
          status: 'completed',
          tool: 'custom',
          target: { type: 'codebase', identifier: '/tmp/repo' },
          findings: [
            {
              id: 'f1',
              tool: 'opengrep',
              severity: 'high',
              title: 'SQL injection',
              description: 'User input concatenated into a query',
              cwe: 'CWE-89',
            },
          ],
          startedAt: new Date('2026-01-02T00:00:00.000Z'),
        },
      ],
      { driverName: 'arniko', toolVersion: '0.2.0' },
    );

    const run = sarif.runs[0];
    expect(run?.tool.driver.name).toBe('arniko');
    expect(run?.tool.driver.version).toBe('0.2.0');
    expect(run?.tool.driver.rules[0]?.properties?.compliance?.['pci-dss']).toEqual(['6.2.4', '6.4.1']);
    expect(run?.results[0]?.ruleId).toBe('CWE-89');
  });

  it('leaves an unmapped finding without a compliance claim', () => {
    const scanResults: ScanResult[] = [
      {
        scanId: 'scan-unmapped',
        status: 'completed',
        tool: 'custom',
        target: { type: 'codebase', identifier: '/tmp/repo' },
        findings: [
          {
            id: 'finding-2',
            tool: 'custom',
            severity: 'low',
            title: 'Something else',
            description: 'No mapping exists for this',
            cwe: 'CWE-9999',
          },
        ],
        startedAt: new Date('2026-01-02T00:00:00.000Z'),
      },
    ];

    const rule = SarifExporter.export(scanResults).runs[0]?.tool.driver.rules[0];
    expect(rule?.properties?.compliance).toBeUndefined();
  });
});
