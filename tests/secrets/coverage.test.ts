/**
 * The pack's shape and its two rules about a pair.
 *
 * A credential catalogue is mostly one expression per format, and the failures
 * that matter are not the misses: they are the pair cases. Two credentials on
 * adjacent lines must keep their own secret, and a value the pack declares
 * publishable must never take a live credential down with it when the two are
 * paired. Both are asserted for every rule that declares a component, and the
 * suite fails when a pairing rule arrives without a denylisted example, so the
 * next rule cannot skip the case by being new.
 */

import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { denied, detectText, detectTree, entropy } from '../../src/secrets/detect.js';
import { compilePack, loadSecretPack, type CompiledRule } from '../../src/secrets/pack.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const FIXTURES = join(REPO, 'benchmark/rules/fixtures/arniko-secrets');
const pack = loadSecretPack();

const suffix = (ruleId: string): string => ruleId.split('.').pop() ?? ruleId;

function fixtureText(ruleId: string, kind: 'vulnerable' | 'safe' | 'negative'): string {
  return readFileSync(join(FIXTURES, suffix(ruleId), kind, 'config.env'), 'utf8').trim();
}

function findings(text: string, file = 'probe.env') {
  return detectText(text, file, pack).filter((entry) => entry.suppressed === null);
}

/** The value the rule captures from its own vulnerable fixture. */
function capturedValue(rule: CompiledRule): string {
  const hits = findings(fixtureText(rule.id, 'vulnerable'), rule.id).filter(
    (entry) => entry.match.rule.id === rule.id
  );
  expect(hits.length, `${rule.id} captures nothing from its own vulnerable fixture`).toBeGreaterThan(0);
  return hits[0]!.match.secret;
}

/**
 * A second value of the same shape, so a pairing test never relies on two rules
 * capturing the same string. A pairing head with no partner is dropped by the
 * detector, so the check is against the rule's expression, applied to the line
 * the rule was written for.
 */
function variantOf(rule: CompiledRule, value: string): string {
  const alphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789';
  for (let at = Math.floor(value.length / 2); at < value.length; at += 1) {
    for (const replacement of alphabet) {
      if (replacement === value[at]) continue;
      const candidate = value.slice(0, at) + replacement + value.slice(at + 1);
      if (captures(rule, candidate)) return candidate;
    }
  }
  throw new Error(`${rule.id}: no second value of the same shape was found`);
}

/** The one fixture line that holds the rule's captured value. */
function fixtureLine(rule: CompiledRule): string {
  const original = capturedValue(rule);
  const found = fixtureText(rule.id, 'vulnerable')
    .split('\n')
    .find((candidate) => candidate.includes(original));
  if (found === undefined) throw new Error(`${rule.id}: no fixture line holds its value`);
  return found;
}

/** Whether the rule's own expression captures this value exactly, as the detector reads it. */
function captures(rule: CompiledRule, value: string): boolean {
  if (rule.entropy !== undefined && entropy(value) < rule.entropy) return false;
  const original = capturedValue(rule);
  rule.pattern.lastIndex = 0;
  return rule.pattern.exec(fixtureLine(rule).split(original).join(value))?.[1] === value;
}

/** The rule's own fixture line, with its captured value replaced. */
function line(rule: CompiledRule, value: string): string {
  return fixtureLine(rule).split(capturedValue(rule)).join(value);
}

const pairingRules = pack.rules.filter((rule) => (rule.components ?? []).length > 0);

/**
 * A head value for each pairing rule that the denylist already declares
 * publishable. The currency pair is AWS's own documented placeholder beside a
 * real secret, which is the case that shipped wrong once.
 */
const DENYLISTED_HEAD: Record<string, string> = {
  'arniko.secret.aws-access-key-id': 'AKIA' + 'IOSFODNN7EXAMPLE',
};

describe('the pack at its current size', () => {
  it('holds at least 200 rules, so coverage cannot shrink unnoticed', () => {
    expect(pack.rules.length).toBeGreaterThanOrEqual(200);
  });

  it('gives every rule a provider, a sentence a reader can act on, and a shape', () => {
    const problems: string[] = [];
    for (const rule of pack.rules) {
      if (!rule.provider) problems.push(`${rule.id}: no provider`);
      if (rule.description.length < 20) problems.push(`${rule.id}: description is a fragment`);
      if ((rule.keywords ?? []).length === 0) problems.push(`${rule.id}: no keyword, so it runs on every file`);
      if (!['critical', 'high', 'medium', 'low'].includes(rule.severity)) problems.push(`${rule.id}: severity ${rule.severity}`);
      if (!['high', 'medium', 'low'].includes(rule.confidence)) problems.push(`${rule.id}: confidence ${rule.confidence}`);
      if ((rule.cwe ?? []).length === 0) problems.push(`${rule.id}: no CWE`);
    }
    expect(problems).toEqual([]);
  });

  it('makes every rule answer whether this build can ask its provider', () => {
    // Exactly one of the two fields, and a reason that says something. A rule
    // that says neither is the gap a credentialed scan could not report.
    const problems: string[] = [];
    for (const rule of pack.rules) {
      const probed = typeof rule.validate === 'string' && rule.validate !== '';
      const marked = typeof rule.needsValidation === 'string' && rule.needsValidation !== '';
      if (probed === marked) problems.push(`${rule.id}: ${probed ? 'declares both' : 'declares neither'}`);
      if (marked && rule.needsValidation!.length < 40) problems.push(`${rule.id}: needsValidation reason is too short to review`);
    }
    expect(problems).toEqual([]);
  });

  it('reports one value once, even when two rules both explain it', () => {
    // A Supabase service-role key is a JWT. Reporting both rows for one
    // credential is a duplicate the reader has to resolve by hand.
    const text = fixtureText('arniko.secret.supabase-service-key', 'vulnerable');
    const hits = findings(text, 'supabase.env');
    expect(hits).toHaveLength(1);
    expect(hits[0]?.match.rule.id).toBe('arniko.secret.supabase-service-key');
  });

  it('keeps the narrower explanation on a tie, and never the weaker one', () => {
    // Severity first, then the number of keyword gates. A pack of two rules over
    // one value is the only way to state that without waiting for two real
    // providers to collide.
    const pack = compilePack(`# pack: synthetic
# version: 1.0.0
rules:
  - id: arniko.secret.shape
    provider: generic
    description: 'A token-shaped value is committed.'
    severity: high
    confidence: high
    keywords: ['value']
    regex: '(shp-[A-Za-z0-9]{20})'
    needsValidation: 'A pack written for one assertion about two rules.'
  - id: arniko.secret.named
    provider: named
    description: 'A named token is committed.'
    severity: high
    confidence: high
    keywords: ['named', 'value']
    regex: '(shp-[A-Za-z0-9]{20})'
    needsValidation: 'A pack written for one assertion about two rules.'
  - id: arniko.secret.critical-shape
    provider: generic
    description: 'A critical token-shaped value is committed.'
    severity: critical
    confidence: high
    keywords: ['critical']
    regex: '(crt-[A-Za-z0-9]{20})'
    needsValidation: 'A pack written for one assertion about two rules.'
  - id: arniko.secret.small-named
    provider: small
    description: 'A small named token is committed.'
    severity: low
    confidence: high
    keywords: ['small', 'critical']
    regex: '(crt-[A-Za-z0-9]{20})'
    needsValidation: 'A pack written for one assertion about two rules.'
`);

    const tie = detectText('value shp-kQ7mZ1pX5tR9wY2nC6vJ', 'tie.env', pack).filter((e) => e.suppressed === null);
    expect(tie.map((entry) => entry.match.rule.id)).toEqual(['arniko.secret.named']);

    const severity = detectText('critical crt-kQ7mZ1pX5tR9wY2nC6vJ', 'severity.env', pack).filter(
      (e) => e.suppressed === null
    );
    expect(severity.map((entry) => entry.match.rule.id)).toEqual(['arniko.secret.critical-shape']);
  });

  it('never lets a suppressed explanation delete the clean finding on the same value', () => {
    // The denylist test is the line's context. The same value on two lines, one
    // of which says "example", is suppressed once and reportable once. Ranking
    // the suppressed row would replace the clean one, and the caller would then
    // drop it, leaving nothing where a finding belonged.
    const pack = compilePack(`# pack: synthetic
# version: 1.0.0
rules:
  - id: arniko.secret.critical-shape
    provider: one
    description: 'A critical value is committed.'
    severity: critical
    confidence: high
    keywords: ['value']
    regex: '(?i)\\b([0-9a-f]{32})\\b'
    needsValidation: 'A pack written for one assertion about suppression.'
  - id: arniko.secret.medium-shape
    provider: two
    description: 'A value is committed.'
    severity: medium
    confidence: high
    keywords: ['value']
    regex: '(?i)\\b([0-9a-f]{32})\\b'
    needsValidation: 'A pack written for one assertion about suppression.'
denylist:
  - id: example-value
    provider: one
    reason: 'A documented placeholder, and the word beside it says so.'
    regex: '^[0-9a-f]+$'
    keywords: ['example']
`);

    const hex = 'a3f91c07'.repeat(4);
    const text = `value example ${hex}\nvalue ${hex}\n`;
    const all = detectText(text, 'context.env', pack);
    const suppressed = all.filter((entry) => entry.suppressed !== null);
    // Both explanations of the value on line 1 are suppressed, and none of line 2.
    expect(suppressed.map((entry) => entry.match.line)).toEqual([1, 1]);

    const reported = all.filter((entry) => entry.suppressed === null);
    expect(reported).toHaveLength(1);
    // The surviving row is the clean line, and severity picks the explanation.
    expect(reported[0]?.match.line).toBe(2);
    expect(reported[0]?.match.rule.id).toBe('arniko.secret.critical-shape');
  });
});

describe('what a rule must not call a credential', () => {
  it('does not read a cache key as a Mailgun key', () => {
    // `key-` alone used to open this rule's gate, so any 32-hex cache key looked
    // like a Mailgun secret in a file that never named Mailgun.
    const text = 'CACHE_KEY=key-' + '4f2a9c1b7e3d5a8f2b6c0d4e8a1f3b7c\n';
    expect(findings(text, 'cache.env').map((entry) => entry.match.rule.id)).toEqual([]);
    // The provider's own label still fires.
    const labelled = 'MAILGUN_API_KEY=key-' + '4f2a9c1b7e3d5a8f2b6c0d4e8a1f3b7c\n';
    expect(findings(labelled, 'mail.env').map((entry) => entry.match.rule.id)).toEqual(['arniko.secret.mailgun-key']);
  });

  it('does not read a line of readable text as an API key', () => {
    // An all-uppercase alphabet accepts words. The entropy floor rejects a
    // repeated shout; the placeholder entry rejects the sentence a person writes
    // to themselves at the length of a real key, which an entropy floor does not
    // stop (that sentence measures 4.0 bits).
    expect(findings(`VULTR_API_KEY=${'KEY1'.repeat(9)}\n`, 'a.env')).toEqual([]);
    expect(findings(`WASABI_ACCESS_KEY=${'KEY1'.repeat(5)}\n`, 'a.env')).toEqual([]);
    expect(findings(`CONFLUENT_API_KEY=${'KEY1'.repeat(4)}\n`, 'a.env')).toEqual([]);

    for (const line of [
      'VULTR_API_KEY=PUTYOURREALVULTRKEYINTHISVARIABLE123',
      'WASABI_ACCESS_KEY=PUTYOURKEYINHERENOW1',
      'CONFLUENT_API_KEY=REPLACEWITHYOURKEY',
    ]) {
      expect(findings(`${line}\n`, 'placeholder.env'), line).toEqual([]);
    }

    // The same label with a key-shaped value still fires.
    expect(findings('VULTR_API_KEY=Q7MZ1PX5TR9WY2NC6VJ4HL8ST2BD0FEG7UKX\n', 'real.env').map((e) => e.match.rule.id)).toEqual([
      'arniko.secret.vultr-api-key',
    ]);
  });
});

describe('two credentials in one file', () => {
  it('declares at least one pairing rule, so the pair tests cannot pass vacuously', () => {
    expect(pairingRules.length).toBeGreaterThan(0);
  });

  it('keeps each adjacent pair with its own secret, one to one', () => {
    const failures: string[] = [];
    for (const rule of pairingRules) {
      const componentRule = pack.rules.find((candidate) => candidate.id === rule.components![0]!.id)!;
      const head = capturedValue(rule);
      const partner = capturedValue(componentRule);
      const head2 = variantOf(rule, head);
      const partner2 = variantOf(componentRule, partner);

      const text = [line(rule, head), line(componentRule, partner), line(rule, head2), line(componentRule, partner2)].join(
        '\n'
      );
      const pairs = findings(text, 'pair.env')
        .filter((entry) => entry.match.rule.id === rule.id && entry.component !== null)
        .map((entry) => [entry.match.secret, entry.component!.secret]);

      const expected = [
        [head, partner],
        [head2, partner2],
      ];
      if (JSON.stringify(pairs) !== JSON.stringify(expected)) {
        failures.push(`${rule.id}: got ${JSON.stringify(pairs)}, wanted ${JSON.stringify(expected)}`);
      }
    }
    expect(failures).toEqual([]);
  });

  it('does not pair a key id with a secret outside its window', () => {
    const failures: string[] = [];
    for (const rule of pairingRules) {
      const componentRule = pack.rules.find((candidate) => candidate.id === rule.components![0]!.id)!;
      const head = capturedValue(rule);
      const partner = capturedValue(componentRule);
      const gap = rule.components![0]!.within + 2;
      const text = [line(rule, head), ...Array.from({ length: gap }, () => '# filler'), line(componentRule, partner)].join(
        '\n'
      );
      const composites = findings(text, 'far.env').filter(
        (entry) => entry.match.rule.id === rule.id && entry.component !== null
      );
      if (composites.length > 0) failures.push(`${rule.id}: paired across ${gap} lines, beyond its ${rule.components![0]!.within}`);
    }
    expect(failures).toEqual([]);
  });

  it('has a denylisted example head for every pairing rule, and the example really is denylisted', () => {
    const missing = pairingRules.filter((rule) => DENYLISTED_HEAD[rule.id] === undefined);
    expect(missing.map((rule) => rule.id)).toEqual([]);
    for (const rule of pairingRules) {
      const example = DENYLISTED_HEAD[rule.id]!;
      // The example must be a value this rule's own expression captures, or the
      // test below would exercise nothing. A pairing head with no partner is
      // dropped by design, so this asks the expression rather than a scan.
      expect(captures(rule, example), `${rule.id} does not capture its own example`).toBe(true);
    }
  });

  it('never lets a denylisted example key absorb the live secret beside it', () => {
    const failures: string[] = [];
    for (const rule of pairingRules) {
      const componentRule = pack.rules.find((candidate) => candidate.id === rule.components![0]!.id)!;
      const example = DENYLISTED_HEAD[rule.id]!;
      const live = capturedValue(componentRule);
      const text = [line(rule, example), line(componentRule, live)].join('\n');
      const hits = findings(text, 'example.env');

      // The example is suppressed by the pack's own entry...
      if (denied(pack, example, line(rule, example)) === null) failures.push(`${rule.id}: example is not denylisted`);
      // ...and the live secret beside it is still reported, as the finding.
      const reported = hits.map((entry) => ({
        rule: entry.match.rule.id,
        secret: entry.component?.secret ?? entry.match.secret,
      }));
      if (reported.length !== 1) {
        failures.push(`${rule.id}: ${reported.length} findings beside a denylisted example (${JSON.stringify(reported)})`);
        continue;
      }
      if (reported[0]!.secret !== live) failures.push(`${rule.id}: the finding is not the live secret`);
      if (reported[0]!.rule !== componentRule.id) failures.push(`${rule.id}: the finding is not attributed to ${componentRule.id}`);
    }
    expect(failures).toEqual([]);
  });
});

describe('detection over a tree', () => {
  it('names every file it skipped, so no scan narrows itself silently', () => {
    const result = detectTree(join(FIXTURES, 'private-key-block'), pack);
    expect(result.filesScanned).toBe(3);
    expect(result.matches.length).toBeGreaterThan(0);
    expect(result.skipped).toEqual([]);
  });
});
