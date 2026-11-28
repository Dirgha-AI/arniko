/**
 * Which rule set a detection came from, asserted at the three points a licence
 * exposure can live.
 *
 * 1. **A default scan uses our rules, needs no network, and finds things.** The
 *    default was a list of `p/…` registry references: LGPL-2.1 plus Commons
 *    Clause, fetched over the network, and absent on an air-gapped install. The
 *    proxy here points at a port nothing answers, so a run that tries to fetch
 *    anything fails rather than quietly falling back.
 * 2. **A registry set is opt-in, accepted, and its findings say so.** Two
 *    sources in one run produce findings that record different sources; the
 *    engine cannot tell them apart, so the adapter must.
 * 3. **A licence that forbids hosted use is honoured through the existing
 *    gate.** The reason a hosted deployment gets is the one `licensing.ts`
 *    produces, not a second wording invented here.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const REPO = join(__dirname, '../..');

const hasBinary = (name: string): boolean => {
  try {
    execFileSync('which', [name], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
};

let binDir: string;

/**
 * A stub that answers its version probe, records argv, and replays one payload
 * per `--config` it was given.
 *
 * The real engine does not say which config produced a result, and this is the
 * fixture for the case where two sources run in one scan: the payload for a
 * registry reference carries a registry-shaped rule id, and the payload for the
 * first-party directory carries an `arniko.` id.
 */
function stub(name: string, bySource: Record<string, string>): { bin: string; argsFile: string } {
  const bin = join(binDir, name);
  const argsFile = join(binDir, `${name}.args`);
  const cases = Object.entries(bySource)
    .map(
      ([marker, payload]) => `  *${marker}*)
    cat <<'PAYLOAD_${marker.replace(/[^a-z0-9]/gi, '_')}'
${payload}
PAYLOAD_${marker.replace(/[^a-z0-9]/gi, '_')}
    ;;
`
    )
    .join('');
  writeFileSync(
    bin,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
args="$*"
for a in "$@"; do echo "$a" >> "${argsFile}"; done
case "$args" in
${cases}  *)
    # A pack the test did not name found nothing in this tree. That is an
    # answer, not a failure: without it a new default pack reads as a broken
    # scanner and every scan it joins is recorded failed.
    echo '{"version":"2.0.0","results":[],"errors":[],"paths":{"scanned":[]}}'
    ;;
esac
exit 0
`
  );
  chmodSync(bin, 0o755);
  return { bin, argsFile };
}

/** One opengrep result with a fixed fingerprint. */
function result(checkId: string, file: string, line: number): string {
  return JSON.stringify({
    check_id: checkId,
    path: file,
    start: { line, col: 1 },
    end: { line, col: 2 },
    extra: {
      severity: 'ERROR',
      message: 'planted',
      lines: 'planted',
      fingerprint: `${checkId}:${file}:${line}`,
      metadata: { cwe: ['CWE-78'], category: 'security' },
    },
  });
}

function report(results: string[], scanned: string[] = ['src/a.ts', 'src/b.ts']): string {
  return `{"version":"2.0.0","results":[${results.join(',')}],"errors":[],"paths":{"scanned":${JSON.stringify(scanned)}}}`;
}

beforeAll(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-provenance-bins-'));
});

describe('a default scan uses the first-party pack and needs no network', () => {
  it('plans only our own sources: on disk, built in, and needing no network', async () => {
    const { resolveRulePlan } = await import('../../src/scanners/opengrep.js');
    const { RULE_SOURCES } = await import('../../src/scanners/ruleSources.js');

    const plan = resolveRulePlan({}, {});

    // Every one of our packs, and nothing else. The default is a set an
    // air-gapped install can run, so every source in it has to be bundled and
    // on disk — how many that is is the pack layout's business, not the
    // invariant's.
    expect(plan.used.map((planned) => planned.source.id)).toEqual(['arniko-core', 'arniko-python-web', 'arniko-java-web']);
    for (const planned of plan.used) {
      expect(planned.source.origin).toBe('first-party');
      expect(planned.source.bundled).toBe(true);
      expect(planned.source.offline).toBe('available');
    }
    expect(plan.excluded).toEqual([]);

    // The rules travel with the package: the directory is there and holds rules.
    for (const planned of plan.used) {
      expect(existsSync(planned.locator), planned.locator).toBe(true);
      expect(readdirSync(planned.locator).filter((file) => file.endsWith('.yml')).length, planned.locator).toBeGreaterThan(0);
    }

    // Nothing in a default pull happens to be a registry reference.
    for (const planned of plan.used) {
      expect(planned.locator.startsWith('p/')).toBe(false);
    }
    expect(RULE_SOURCES['arniko-core']?.licence.redistributable).toBe(true);
  });

  it('passes the bundled directory to --config and tags every finding with it', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const { firstPartyRulesDir, firstPartyPackDir, JAVA_WEB_LOCATOR, RULE_SOURCES } = await import(
      '../../src/scanners/ruleSources.js'
    );

    const { bin, argsFile } = stub('opengrep-default', {
      'rules/first-party': report([
        result('rules.first-party.arniko.command-injection.javascript', 'src/run.ts', 7),
      ]),
      // The other default sources run, and find nothing here: a stub that
      // answered only the first would make the rest look like a failure.
      'rules/python-web': report([]),
      'rules/java-web': report([]),
    });

    // A tree holding a file of each language, because the adapter reads the
    // target before it starts and leaves out a pack the tree cannot use. The
    // checkout's own `src` has no Java or Python in it, so scanning that would
    // assert a plan wider than the run.
    const target = mkdtempSync(join(tmpdir(), 'arniko-default-target-'));
    for (const file of ['src/run.ts', 'src/model.py', 'src/main/Handler.java']) {
      mkdirSync(join(target, file, '..'), { recursive: true });
      writeFileSync(join(target, file), '// placeholder\n');
    }

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: target });

    expect(scanned.status).toBe('completed');
    expect(scanned.findings).toHaveLength(1);
    expect(scanned.findings[0]?.ruleSource).toEqual({
      id: 'arniko-core',
      origin: 'first-party',
      licence: RULE_SOURCES['arniko-core']?.licence.spdx,
      redistributable: true,
      commercialUse: true,
      ref: firstPartyRulesDir(),
    });
    // The rule id is the stable one: the install path is not part of it.
    expect(scanned.findings[0]?.ruleId).toBe('arniko.command-injection.javascript');

    const argv = readFileSync(argsFile, 'utf8');
    expect(argv).toContain(firstPartyRulesDir());
    // The third default pack has to reach the engine as well: a plan that
    // dropped it would leave the Java classes unscanned while the scan still
    // read as completed.
    expect(argv).toContain(firstPartyPackDir(JAVA_WEB_LOCATOR));
    expect(argv).not.toMatch(/^p\//m);
  });

  it.skipIf(!hasBinary('opengrep'))('finds planted defects with the real engine while every network path is dead', async () => {
    // A proxy that answers nothing: any registry fetch fails instead of
    // succeeding quietly, which is what an air-gapped install looks like.
    const saved = {
      HTTP_PROXY: process.env.HTTP_PROXY,
      HTTPS_PROXY: process.env.HTTPS_PROXY,
      http_proxy: process.env.http_proxy,
      https_proxy: process.env.https_proxy,
      NO_PROXY: process.env.NO_PROXY,
    };
    const dead = 'http://127.0.0.1:9';
    process.env.HTTP_PROXY = dead;
    process.env.HTTPS_PROXY = dead;
    process.env.http_proxy = dead;
    process.env.https_proxy = dead;
    delete process.env.NO_PROXY;

    const tree = mkdtempSync(join(tmpdir(), 'arniko-offline-'));
    cpSync(join(REPO, 'tests/fixtures/scan'), tree, { recursive: true });

    try {
      const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
      const scanned = await new OpenGrepScanner().run({ type: 'codebase', identifier: tree });

      expect(scanned.status).toBe('completed');
      expect(scanned.findings.length).toBeGreaterThan(0);
      for (const finding of scanned.findings) {
        expect(finding.ruleSource?.id).toBe('arniko-core');
      }
      // The behaviour, not just the shape: the pack finds the planted
      // deserialisation and the committed credential in this tree.
      const classes = new Set(scanned.findings.map((finding) => finding.ruleId?.split('.')[1]));
      expect(classes.has('deserialization')).toBe(true);
      expect(classes.has('hardcoded-credentials')).toBe(true);
    } finally {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  }, 120_000);
});

describe('a registry set is opt-in and its findings record the source', () => {
  it('does not run a registry set the operator has not accepted, and says what to set', async () => {
    const { resolveRulePlan } = await import('../../src/scanners/opengrep.js');

    const plan = resolveRulePlan({ rules: ['semgrep-secrets'] }, {});

    expect(plan.used).toEqual([]);
    expect(plan.excluded).toHaveLength(1);
    expect(plan.excluded[0]?.id).toBe('semgrep-secrets');
    expect(plan.excluded[0]?.reason).toContain('ARNIKO_ACCEPT_RULE_TERMS=semgrep-secrets');
    expect(plan.excluded[0]?.reason).toContain('Commons-Clause');
  });

  it('runs it once accepted, and tags each finding with the source that produced it', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const { firstPartyRulesDir } = await import('../../src/scanners/ruleSources.js');

    const { bin } = stub('opengrep-two-sources', {
      'p/secrets': report([result('generic.secrets.aws-key', 'src/config.ts', 2)]),
      'rules/first-party': report([result('rules.first-party.arniko.sql-injection.python', 'src/db.py', 11)]),
    });

    const saved = process.env.ARNIKO_ACCEPT_RULE_TERMS;
    process.env.ARNIKO_ACCEPT_RULE_TERMS = 'semgrep-secrets';
    try {
      const scanned = await new OpenGrepScanner({
        binary: bin,
        rules: ['arniko-core', 'semgrep-secrets'],
      }).run({ type: 'codebase', identifier: 'src' });

      expect(scanned.status).toBe('completed');
      const bySource = new Map(scanned.findings.map((finding) => [finding.ruleId, finding.ruleSource]));
      expect(bySource.get('arniko.sql-injection.python')).toMatchObject({
        id: 'arniko-core',
        origin: 'first-party',
        licence: 'Apache-2.0 OR MPL-2.0',
        ref: firstPartyRulesDir(),
      });
      expect(bySource.get('generic.secrets.aws-key')).toMatchObject({
        id: 'semgrep-secrets',
        origin: 'registry',
        licence: 'LGPL-2.1-only AND LicenseRef-Commons-Clause-1.0',
        redistributable: false,
        commercialUse: true,
        ref: 'p/secrets',
      });
      // The scan also records what it used and what it did not.
      expect(scanned.metadata?.['ruleSources']).toEqual([
        { id: 'arniko-core', locator: firstPartyRulesDir(), findings: 1 },
        { id: 'semgrep-secrets', locator: 'p/secrets', findings: 1 },
      ]);
    } finally {
      if (saved === undefined) delete process.env.ARNIKO_ACCEPT_RULE_TERMS;
      else process.env.ARNIKO_ACCEPT_RULE_TERMS = saved;
    }
  });

  it('refuses a registry reference that the registry has no licence position for', async () => {
    const { resolveRulePlan } = await import('../../src/scanners/opengrep.js');

    const plan = resolveRulePlan({ rules: ['p/some-unlisted-pack'] }, { ARNIKO_ACCEPT_RULE_TERMS: 'all' });

    expect(plan.used).toEqual([]);
    expect(plan.excluded[0]?.reason).toContain('no licence position');
  });
});

describe('a hosted deployment excludes a rule source its licence forbids', () => {
  it('excludes the Commons-Clause set with the existing gate’s own wording', async () => {
    const { planRuleSources, RULE_SOURCES } = await import('../../src/scanners/ruleSources.js');
    const { blockedReason } = await import('../../src/scanners/licensing.js');

    const plan = planRuleSources(
      { rules: ['semgrep-security-audit'] },
      { ARNIKO_ACCEPT_RULE_TERMS: 'semgrep-security-audit', ARNIKO_DEPLOYMENT: 'hosted' }
    );

    expect(plan.used).toEqual([]);
    expect(plan.excluded).toHaveLength(1);
    // The same function, the same sentence: this is the scanner gate reading a
    // rule source, not a second policy written for rules.
    expect(plan.excluded[0]?.reason).toBe(
      blockedReason('rule source semgrep-security-audit', RULE_SOURCES['semgrep-security-audit']!.licence, 'hosted')
    );
    expect(plan.excluded[0]?.reason).toContain('ARNIKO_DEPLOYMENT=hosted');
    expect(plan.excluded[0]?.reason).toContain('Commons Clause');
  });

  it('lets a self-hosted deployment run the same accepted set', async () => {
    const { planRuleSources } = await import('../../src/scanners/ruleSources.js');

    const plan = planRuleSources(
      { rules: ['semgrep-security-audit'] },
      { ARNIKO_ACCEPT_RULE_TERMS: 'semgrep-security-audit' }
    );

    expect(plan.used.map((planned) => planned.source.id)).toEqual(['semgrep-security-audit']);
    expect(plan.excluded).toEqual([]);
  });

  it('never drops the first-party pack in a hosted deployment', async () => {
    const { planRuleSources } = await import('../../src/scanners/ruleSources.js');

    const plan = planRuleSources({}, { ARNIKO_DEPLOYMENT: 'hosted' });

    expect(plan.used.map((planned) => planned.source.id)).toEqual(['arniko-core', 'arniko-python-web', 'arniko-java-web']);
  });
});

describe('the finding carries its rule’s provenance into the contract', () => {
  it('writes ruleSource through the normaliser, and null when a scanner uses no rules', async () => {
    const { normaliseScan } = await import('../../src/contract/normalise.js');

    const document = await normaliseScan({
      scanId: 'scan-provenance',
      status: 'completed',
      target: 'src',
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 2 }],
      findings: [
        {
          tool: 'opengrep',
          severity: 'high',
          title: 'arniko.command-injection.javascript',
          description: 'request data reaches a shell',
          message: 'arniko.command-injection.javascript: request data reaches a shell',
          file: 'src/run.ts',
          line: 7,
          ruleId: 'arniko.command-injection.javascript',
          ruleSource: {
            id: 'arniko-core',
            origin: 'first-party',
            licence: 'Apache-2.0 OR MPL-2.0',
            redistributable: true,
            commercialUse: true,
            ref: 'rules/first-party',
          },
        },
        {
          tool: 'trivy',
          severity: 'high',
          title: 'CVE-2021-44228',
          description: 'log4j',
          message: 'CVE-2021-44228: log4j',
          file: 'pom.xml',
          line: 22,
        },
      ],
      validate: true,
    });

    const [firstParty, dependency] = document.findings;
    expect(firstParty?.ruleSource).toEqual({
      id: 'arniko-core',
      origin: 'first-party',
      licence: 'Apache-2.0 OR MPL-2.0',
      redistributable: true,
      commercialUse: true,
      ref: 'rules/first-party',
    });
    // A dependency scanner reports a package, not a rule: null, not unknown.
    expect(dependency?.ruleSource).toBeNull();
  });
});
