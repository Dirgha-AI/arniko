/**
 * The policy gate's three outcomes and the decisions behind them.
 *
 * The exit codes are the contract: 0 pass, 1 violation, 2 error. Each test
 * names the code it expects, so a change that turns an unreadable policy into a
 * pass fails here rather than in a pipeline.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { analyzeLicenses } from '../../src/compliance/license/analyze.js';
import {
  defaultLicensePolicy,
  evaluateLicensePolicy,
  LICENSE_EXIT,
  LicensePolicyError,
  parseLicensePolicy,
  type LicensePolicy,
} from '../../src/compliance/license/policy.js';
import { fromSbomDocument } from '../../src/compliance/license/sbom-input.js';

const now = new Date('2026-06-01T00:00:00.000Z');
const fixture = (name: string): string =>
  readFileSync(fileURLToPath(new URL(`../fixtures/license/${name}`, import.meta.url)), 'utf8');

interface ComponentSpec {
  name: string;
  licences: string[];
  scope?: 'required' | 'excluded';
}

function reportFor(components: ComponentSpec[]) {
  const input = fromSbomDocument(
    {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      version: 1,
      metadata: {
        component: { type: 'application', name: 'app', version: '1.0.0', purl: 'pkg:npm/app@1.0.0' },
      },
      components: components.map((component) => ({
        type: 'library',
        name: component.name,
        version: '1.0.0',
        purl: `pkg:npm/${component.name}@1.0.0`,
        scope: component.scope ?? 'required',
        licenses: component.licences.map((expression) => ({ license: { id: expression } })),
      })),
    },
    'fixture.json',
  );
  return analyzeLicenses(input);
}

function policy(overrides: Partial<LicensePolicy> = {}): LicensePolicy {
  return { ...defaultLicensePolicy(), ...overrides };
}

describe('the default policy', () => {
  it('denies strong copyleft at runtime and exits 1', () => {
    const decision = evaluateLicensePolicy(reportFor([{ name: 'gpl', licences: ['GPL-3.0-only'] }]), policy(), { now });
    expect(decision.exitCode).toBe(LICENSE_EXIT.violation);
    expect(decision.outcome).toBe('violation');
    expect(decision.counts.deny).toBe(1);
    expect(decision.violations[0]?.reasons.join(' ')).toContain('strong copyleft');
  });

  it('reports a dev-only strong copyleft without failing the gate', () => {
    const decision = evaluateLicensePolicy(
      reportFor([{ name: 'gpl-dev', licences: ['GPL-3.0-only'], scope: 'excluded' }]),
      policy(),
      { now },
    );
    expect(decision.exitCode).toBe(LICENSE_EXIT.pass);
    expect(decision.counts.review).toBe(1);
    expect(decision.outcomes[0]?.scope).toBe('dev');
    expect(decision.outcomes[0]?.reasons.join(' ')).toContain('dev-only');
  });

  it('reviews weak copyleft at runtime and exits 0 unless review fails', () => {
    const report = reportFor([{ name: 'mpl', licences: ['MPL-2.0'] }]);
    const pass = evaluateLicensePolicy(report, policy(), { now });
    expect(pass.exitCode).toBe(LICENSE_EXIT.pass);
    expect(pass.counts.review).toBe(1);

    const fail = evaluateLicensePolicy(report, policy({ failOnReview: true }), { now });
    expect(fail.exitCode).toBe(LICENSE_EXIT.violation);
  });

  it('reviews an unknown id and denies a malformed expression', () => {
    const unknown = evaluateLicensePolicy(reportFor([{ name: 'odd', licences: ['Foobar-1.0'] }]), policy(), { now });
    expect(unknown.exitCode).toBe(LICENSE_EXIT.pass);
    expect(unknown.counts.review).toBe(1);

    const malformed = evaluateLicensePolicy(reportFor([{ name: 'bad', licences: ['MIT AND'] }]), policy(), { now });
    expect(malformed.exitCode).toBe(LICENSE_EXIT.violation);
    expect(malformed.counts.deny).toBe(1);
  });

  it('reviews a component that states no licence', () => {
    const decision = evaluateLicensePolicy(reportFor([{ name: 'none', licences: [] }]), policy(), { now });
    expect(decision.exitCode).toBe(LICENSE_EXIT.pass);
    expect(decision.counts.review).toBe(1);
    expect(decision.outcomes[0]?.reasons.join(' ')).toContain('NOASSERTION');
  });
});

describe('list overrides', () => {
  it('an allow entry overrides the copyleft default', () => {
    const decision = evaluateLicensePolicy(
      reportFor([{ name: 'gpl', licences: ['GPL-3.0-only'] }]),
      policy({ allow: ['GPL-3.0-only'] }),
      { now },
    );
    expect(decision.exitCode).toBe(LICENSE_EXIT.pass);
    expect(decision.counts.allow).toBe(1);
  });

  it('a deny entry wins over the permissive default', () => {
    const decision = evaluateLicensePolicy(
      reportFor([{ name: 'mit', licences: ['MIT'] }]),
      policy({ deny: ['MIT'] }),
      { now },
    );
    expect(decision.exitCode).toBe(LICENSE_EXIT.violation);
    expect(decision.violations[0]?.reasons).toContain('MIT is on the deny list');
  });

  it('a review entry names its reason', () => {
    const decision = evaluateLicensePolicy(
      reportFor([{ name: 'mpl', licences: ['MPL-2.0'] }]),
      policy({ review: ['MPL-2.0'] }),
      { now },
    );
    expect(decision.counts.review).toBe(1);
    expect(decision.outcomes[0]?.reasons).toContain('MPL-2.0 is on the review list');
  });

  it('honours the permissive alternative of an OR, and can deny both', () => {
    const report = reportFor([{ name: 'dual', licences: ['MIT OR GPL-3.0-only'] }]);
    const permitted = evaluateLicensePolicy(report, policy(), { now });
    expect(permitted.exitCode).toBe(LICENSE_EXIT.pass);
    expect(permitted.outcomes[0]?.alternative).toBe('MIT');

    const denied = evaluateLicensePolicy(report, policy({ deny: ['MIT', 'GPL-3.0-only'] }), { now });
    expect(denied.exitCode).toBe(LICENSE_EXIT.violation);
  });
});

describe('dev-only components', () => {
  it('a denied dev component does not fail unless failOnDev is set', () => {
    const report = reportFor([{ name: 'gpl-dev', licences: ['GPL-3.0-only'], scope: 'excluded' }]);
    const notGated = evaluateLicensePolicy(report, policy({ deny: ['GPL-3.0-only'] }), { now });
    expect(notGated.exitCode).toBe(LICENSE_EXIT.pass);
    expect(notGated.counts.deny).toBe(1);

    const gated = evaluateLicensePolicy(report, policy({ deny: ['GPL-3.0-only'], failOnDev: true }), { now });
    expect(gated.exitCode).toBe(LICENSE_EXIT.violation);
  });

  it('includeDev false reports it without judging it', () => {
    const decision = evaluateLicensePolicy(
      reportFor([{ name: 'gpl-dev', licences: ['GPL-3.0-only'], scope: 'excluded' }]),
      policy({ includeDev: false, deny: ['GPL-3.0-only'], failOnDev: true }),
      { now },
    );
    expect(decision.exitCode).toBe(LICENSE_EXIT.pass);
    expect(decision.counts.notJudged).toBe(1);
    expect(decision.outcomes[0]?.action).toBe('not_judged');
  });
});

describe('boundary exceptions', () => {
  it('an exception with a written reason allows weak copyleft and is counted', () => {
    const parsed = parseLicensePolicy(fixture('policy-boundary.json'), 'policy-boundary.json');
    const decision = evaluateLicensePolicy(reportFor([{ name: 'mpl', licences: ['MPL-2.0'] }]), parsed, { now });
    expect(decision.exitCode).toBe(LICENSE_EXIT.pass);
    expect(decision.counts.boundaryExceptionsApplied).toBe(1);
    expect(decision.outcomes[0]?.boundaryException?.license).toBe('MPL-2.0');
  });

  it('an expired exception is not applied and is named', () => {
    const parsed = parseLicensePolicy(fixture('policy-boundary.json'), 'policy-boundary.json');
    const decision = evaluateLicensePolicy(
      reportFor([{ name: 'mpl', licences: ['MPL-2.0'] }]),
      parsed,
      { now: new Date('2028-01-01T00:00:00.000Z') },
    );
    expect(decision.counts.review).toBe(1);
    expect(decision.warnings.join(' ')).toContain('expired');
  });

  it('an exception that matches nothing is a warning', () => {
    const parsed = parseLicensePolicy(fixture('policy-boundary.json'), 'policy-boundary.json');
    const decision = evaluateLicensePolicy(reportFor([{ name: 'mit', licences: ['MIT'] }]), parsed, { now });
    expect(decision.warnings.join(' ')).toContain('not applied');
  });

  it('a strong copyleft exception is refused when the policy is read', () => {
    expect(() => parseLicensePolicy(fixture('policy-invalid.json'), 'policy-invalid.json')).toThrow(
      LicensePolicyError,
    );
    try {
      parseLicensePolicy(fixture('policy-invalid.json'), 'policy-invalid.json');
    } catch (error) {
      const issues = (error as LicensePolicyError).issues.join('\n');
      expect(issues).toContain('GPL-3.0-only');
      expect(issues).toContain('strong copyleft');
      expect(issues).toContain('/boundaryExceptions[0]/reason');
      expect(issues).toContain('/invented');
    }
  });
});

describe('policy files', () => {
  it('reads the allow, deny and review lists', () => {
    const parsed = parseLicensePolicy(fixture('policy-allow.json'), 'policy-allow.json');
    expect(parsed.allow).toEqual(['AGPL-3.0-only', 'GPL-3.0-only']);
    expect(parsed.deny).toEqual(['MIT']);
    expect(parsed.review).toEqual(['MPL-2.0']);
    expect(parsed.includeDev).toBe(true);
    expect(parsed.failOnReview).toBe(false);
  });

  it('rejects a broken schema, an unknown field and a contradictory list', () => {
    const cases: Array<[string, string]> = [
      ['{"schema":"arniko.policy/1"}', '/schema'],
      ['{"schema":"arniko.license-policy/1","invented":true}', '/invented'],
      ['{"schema":"arniko.license-policy/1","allow":["MIT"],"deny":["MIT"]}', 'one id has one action'],
      ['{"schema":"arniko.license-policy/1","allow":["MIT OR Apache-2.0"]}', 'more than one licence term'],
      ['not json', 'not JSON'],
    ];
    for (const [text, fragment] of cases) {
      try {
        parseLicensePolicy(text, 'inline');
        throw new Error(`expected ${text} to be rejected`);
      } catch (error) {
        expect(error).toBeInstanceOf(LicensePolicyError);
        expect((error as LicensePolicyError).message).toContain(fragment);
      }
    }
  });
});

describe('fail-closed inputs', () => {
  it('an unreadable SBOM source exits 2 when nothing else violates', () => {
    const report = analyzeLicenses({
      root: { name: 'app', version: '1.0.0' },
      components: [],
      unresolved: [],
      unreadable: [{ file: 'Cargo.lock', detail: 'unexpected end of JSON' }],
      warnings: [],
    });
    const decision = evaluateLicensePolicy(report, policy(), { now });
    expect(decision.exitCode).toBe(LICENSE_EXIT.error);
    expect(decision.outcome).toBe('error');
    expect(decision.errors[0]?.detail).toContain('Cargo.lock');
  });

  it('a violation outranks an unreadable source, so the finding is not hidden', () => {
    const input = fromSbomDocument(
      {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        version: 1,
        components: [{ type: 'library', name: 'gpl', version: '1.0.0', purl: 'pkg:npm/gpl@1.0.0', licenses: [{ license: { id: 'GPL-3.0-only' } }] }],
      },
      'fixture.json',
    );
    const report = analyzeLicenses({
      ...input,
      unreadable: [{ file: 'Cargo.lock', detail: 'unexpected end of JSON' }],
    });
    const decision = evaluateLicensePolicy(report, policy(), { now });
    expect(decision.exitCode).toBe(LICENSE_EXIT.violation);
    expect(decision.errors).toHaveLength(1);
  });

  it('an empty document passes with a warning, not silently', () => {
    const decision = evaluateLicensePolicy(reportFor([]), policy(), { now });
    expect(decision.exitCode).toBe(LICENSE_EXIT.pass);
    expect(decision.warnings.join(' ')).toContain('no components');
  });
});
