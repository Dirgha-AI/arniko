/**
 * The CRD is the part a cluster enforces, and the operator is the part that has
 * to live inside it. A schema that forbids a field the operator writes rejects
 * every status patch with a 422 at runtime, which reads as a broken operator and
 * is really a broken manifest.
 *
 * So the manifest is read here and compared with the vocabulary in the code.
 */

import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import { TARGET_TYPES, parseScanSpec } from '../../src/operator/crd.js';

const crd = parseYaml(readFileSync(new URL('../../deploy/operator/crd.yaml', import.meta.url), 'utf8')) as {
  spec: {
    group: string;
    scope: string;
    names: { kind: string; plural: string };
    versions: Array<{
      name: string;
      served: boolean;
      storage: boolean;
      subresources?: Record<string, unknown>;
      schema: { openAPIV3Schema: { properties: Record<string, Record<string, unknown>> } };
    }>;
  };
};

const version = crd.spec.versions[0]!;
const schema = version.schema.openAPIV3Schema.properties;
const spec = schema['spec'] as { required: string[]; properties: Record<string, Record<string, unknown>> };
const status = schema['status'] as { properties: Record<string, Record<string, unknown>> };

describe('the ArnikoScan CRD', () => {
  it('is namespaced, served and stored, with a status subresource', () => {
    expect(crd.spec.group).toBe('arniko.dirgha.ai');
    expect(crd.spec.scope).toBe('Namespaced');
    expect(crd.spec.names).toMatchObject({ kind: 'ArnikoScan', plural: 'arnikoscans' });
    expect(version.name).toBe('v1alpha1');
    expect(version.served).toBe(true);
    expect(version.storage).toBe(true);
    expect(version.subresources).toHaveProperty('status');
  });

  it('requires a target, so a resource cannot describe a scan of nothing', () => {
    expect(spec.required).toContain('target');
    expect(spec.properties['target']).toMatchObject({ type: 'string', minLength: 1 });
  });

  it('offers exactly the target types the operator accepts', () => {
    expect(spec.properties['targetType']!['enum']).toEqual([...TARGET_TYPES]);
  });

  it('allows every phase the operator writes', () => {
    const phases = status.properties['phase']!['enum'] as string[];
    for (const phase of ['Pending', 'Running', 'Succeeded', 'Failed']) {
      expect(phases).toContain(phase);
    }
  });

  it('allows every condition type the operator writes', () => {
    const conditions = status.properties['conditions'] as {
      items: { properties: { type: { enum: string[] }; status: { enum: string[] } } };
    };
    expect(conditions.items.properties.type.enum).toEqual(['Ready', 'ScanSucceeded']);
    expect(conditions.items.properties.status.enum).toEqual(['True', 'False', 'Unknown']);
  });

  it('lets findings be null, which is the shape a run that analysed nothing reports', () => {
    const findings = (status.properties['lastRun'] as {
      properties: { findings: { nullable?: boolean; description?: string } };
    }).properties.findings;
    expect(findings.nullable).toBe(true);
    expect(findings.description).toMatch(/never a zero/i);
  });

  it('accepts the example resource as it stands', () => {
    const example = parseYaml(
      readFileSync(new URL('../../deploy/operator/example-scan.yaml', import.meta.url), 'utf8')
    ) as { spec: unknown };
    const parsed = parseScanSpec(example.spec);
    expect(parsed.ok).toBe(true);
    expect(parsed.ok && parsed.spec).toMatchObject({
      target: '/srv/sources/payments-api',
      targetType: 'repository',
      schedule: '0 3 * * *',
    });
  });
});
