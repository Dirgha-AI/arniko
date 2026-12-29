/**
 * Opengrep's rule resolution, and the two ways it reports a scan of nothing.
 *
 * Opengrep fetches its rules from a registry unless it is pointed at a local
 * ruleset, and it exits 0 whether the rules failed to resolve or the tree was
 * simply all excluded. Both produce `{"results": [], "errors": [...]}` or an
 * empty `paths.scanned`, and both must land as `skipped` with the tool's own
 * words: a completed scan with no findings says the target was examined and is
 * clean, which is the one thing those two runs did not establish.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

/** The real message opengrep 2.0.0 emits for an unreachable rule source. */
const MISSING_CONFIG_OUTPUT = JSON.stringify({
  version: '2.0.0',
  results: [],
  errors: [
    {
      code: 7,
      level: 'error',
      type: 'Missing config',
      message: 'unable to find a config; path `/nope/rules.yml` does not exist',
    },
  ],
  paths: { scanned: [] },
});

/** What a run over a tree that is entirely under `tests/` produces. */
const NOTHING_SCANNED_OUTPUT = JSON.stringify({
  version: '2.0.0',
  results: [],
  errors: [],
  paths: { scanned: [] },
});

/** A run that read files and found nothing. */
const CLEAN_OUTPUT = JSON.stringify({
  version: '2.0.0',
  results: [],
  errors: [],
  paths: { scanned: ['src/a.ts', 'src/b.ts'] },
});

let binDir: string;

/** A stub that answers its version probe, then replays `payload` and records its argv. */
function stub(
  name: string,
  payload: string,
  exitCode = 0,
  versionArgs = '--version'
): { bin: string; argsFile: string } {
  const bin = join(binDir, name);
  const argsFile = join(binDir, `${name}.args`);
  writeFileSync(
    bin,
    `#!/bin/sh
if [ "$1" = "${versionArgs}" ]; then echo "2.0.0"; exit 0; fi
for a in "$@"; do echo "$a" >> "${argsFile}"; done
cat <<'PAYLOAD'
${payload}
PAYLOAD
exit ${exitCode}
`
  );
  chmodSync(bin, 0o755);
  return { bin, argsFile };
}

beforeAll(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-opengrep-bins-'));
});

describe('opengrep rule resolution', () => {
  it('prefers an explicit configPath, then rules, then OPENGREP_RULES, then the first-party pack', async () => {
    const { resolveRuleSources } = await import('../../src/scanners/opengrep.js');
    const { firstPartyRulesDir, JAVA_WEB_LOCATOR, PYTHON_WEB_LOCATOR } = await import('../../src/scanners/ruleSources.js');
    const { firstPartyPackDir } = await import('../../src/scanners/ruleSources.js');

    expect(resolveRuleSources({ configPath: './one.yml', rules: ['semgrep-python'] }, { OPENGREP_RULES: 'a,b' })).toEqual([
      './one.yml',
    ]);
    // A registry set is opt-in twice over: the operator names it, and the
    // operator accepts its terms. Named without the acceptance it does not run.
    expect(resolveRuleSources({ rules: ['p/python'] }, { OPENGREP_RULES: 'a,b' })).toEqual([]);
    expect(
      resolveRuleSources({ rules: ['p/python'] }, { ARNIKO_ACCEPT_RULE_TERMS: 'semgrep-python' })
    ).toEqual(['p/python']);
    expect(resolveRuleSources({}, { OPENGREP_RULES: ' ./rules/ , ./more/ ' })).toEqual(['./rules/', './more/']);
    // The default is our own rules: on disk, no network, ours to license. All
    // three: the shared pack and the two web packs beside it.
    expect(resolveRuleSources({}, {})).toEqual([
      firstPartyRulesDir(),
      firstPartyPackDir(PYTHON_WEB_LOCATOR),
      firstPartyPackDir(JAVA_WEB_LOCATOR),
    ]);
  });

  it('tells a registry reference from a path on disk', async () => {
    const { isLocalRuleSource } = await import('../../src/scanners/opengrep.js');

    // The registry prefixes are what an id looks like; everything else is
    // something the tool will try to read from the filesystem.
    expect(isLocalRuleSource('p/python')).toBe(false);
    expect(isLocalRuleSource('r/typescript.lang.security')).toBe(false);
    expect(isLocalRuleSource('auto')).toBe(false);
    expect(isLocalRuleSource('./rules/security.yml')).toBe(true);
    expect(isLocalRuleSource('/opt/arniko/rules')).toBe(true);
  });

  it('names the rule source it could not find instead of scanning without rules', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const result = await new OpenGrepScanner({
      binary: stub('opengrep-unused', CLEAN_OUTPUT).bin,
      rules: ['./no-such-rules.yml'],
    }).run({ type: 'codebase', identifier: 'tests/fixtures/scan' });

    expect(result.status).toBe('skipped');
    expect(result.findings).toEqual([]);
    expect(result.reason).toContain('./no-such-rules.yml');
    expect(result.reason).toContain('OPENGREP_RULES');
  });

  it('passes OPENGREP_RULES through to --config so an air-gapped install can run', async () => {
    const { resolveRuleSources } = await import('../../src/scanners/opengrep.js');
    const rulesDir = mkdtempSync(join(tmpdir(), 'arniko-local-rules-'));
    const rule = join(rulesDir, 'security.yml');
    writeFileSync(rule, 'rules: []\n');

    const previous = process.env['OPENGREP_RULES'];
    process.env['OPENGREP_RULES'] = rule;
    try {
      const sources = resolveRuleSources({});
      expect(sources).toEqual([rule]);

      const { bin, argsFile } = stub('opengrep-local-rules', CLEAN_OUTPUT);
      const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
      const result = await new OpenGrepScanner({ binary: bin }).run({
        type: 'codebase',
        identifier: 'tests/fixtures/scan',
      });

      expect(result.status).toBe('completed');
      const { readFileSync } = await import('fs');
      const argv = readFileSync(argsFile, 'utf8');
      expect(argv).toContain('--config');
      expect(argv).toContain(rule);
    } finally {
      if (previous === undefined) delete process.env['OPENGREP_RULES'];
      else process.env['OPENGREP_RULES'] = previous;
    }
  });

  it('passes a rule pack directory as its rule files, not the fixtures beside them', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const pack = mkdtempSync(join(tmpdir(), 'arniko-pack-'));
    writeFileSync(join(pack, 'rules.yml'), 'rules: []\n');
    mkdirSync(join(pack, 'fixtures', 'case'), { recursive: true });
    writeFileSync(join(pack, 'fixtures', 'case', 'workflow.yml'), 'name: CI\non: push\n');

    const { bin, argsFile } = stub('opengrep-pack-fixtures', CLEAN_OUTPUT);
    const result = await new OpenGrepScanner({ binary: bin, rules: [pack] }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    const argv = readFileSync(argsFile, 'utf8').split('\n');
    expect(argv).toContain(join(pack, 'rules.yml'));
    expect(argv).not.toContain(join(pack, 'fixtures'));
  });

  it('loads nested rule subdirectories such as an upstream audit/ pack, skipping fixtures and .test.yaml files', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const pack = mkdtempSync(join(tmpdir(), 'arniko-nested-pack-'));
    writeFileSync(join(pack, 'top.yaml'), 'rules: []\n');
    mkdirSync(join(pack, 'audit', 'crypto'), { recursive: true });
    writeFileSync(join(pack, 'audit', 'nested.yaml'), 'rules: []\n');
    writeFileSync(join(pack, 'audit', 'crypto', 'deep.yml'), 'rules: []\n');
    writeFileSync(join(pack, 'audit', 'case.test.yaml'), 'name: fixture\n');
    mkdirSync(join(pack, 'fixtures', 'case'), { recursive: true });
    writeFileSync(join(pack, 'fixtures', 'case', 'workflow.yml'), 'name: CI\non: push\n');

    const { bin, argsFile } = stub('opengrep-nested-pack', CLEAN_OUTPUT);
    const result = await new OpenGrepScanner({ binary: bin, rules: [pack] }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    const argv = readFileSync(argsFile, 'utf8').split('\n');
    expect(argv).toContain(join(pack, 'top.yaml'));
    expect(argv).toContain(join(pack, 'audit', 'nested.yaml'));
    expect(argv).toContain(join(pack, 'audit', 'crypto', 'deep.yml'));
    expect(argv).not.toContain(join(pack, 'audit', 'case.test.yaml'));
    expect(argv.join('\n')).not.toContain(join(pack, 'fixtures'));
  });

  it('loads nested rule files from a directory that has no rule YAML at its top level', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const pack = mkdtempSync(join(tmpdir(), 'arniko-tree-pack-'));
    mkdirSync(join(pack, 'java', 'lang', 'security', 'audit'), { recursive: true });
    const rule = join(pack, 'java', 'lang', 'security', 'audit', 'nested.yaml');
    writeFileSync(rule, 'rules: []\n');
    mkdirSync(join(pack, 'fixtures', 'case'), { recursive: true });
    writeFileSync(join(pack, 'fixtures', 'case', 'workflow.yml'), 'name: CI\non: push\n');

    const { bin, argsFile } = stub('opengrep-tree-pack', CLEAN_OUTPUT);
    const result = await new OpenGrepScanner({ binary: bin, rules: [pack] }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    const argv = readFileSync(argsFile, 'utf8').split('\n');
    expect(argv).toContain(rule);
    expect(argv).not.toContain(pack);
  });
});

describe('opengrep reports a scan of nothing as skipped, never as clean', () => {
  it('skips with the tool\'s own reason when the rules could not be resolved', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const result = await new OpenGrepScanner({
      binary: stub('opengrep-no-config', MISSING_CONFIG_OUTPUT).bin,
    }).run({ type: 'codebase', identifier: 'tests/fixtures/scan' });

    expect(result.status).toBe('skipped');
    expect(result.findings).toEqual([]);
    expect(result.reason).toContain('Missing config');
    expect(result.reason).toContain('does not exist');
  });

  it('skips when it read no files, naming the default exclusions', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const result = await new OpenGrepScanner({
      binary: stub('opengrep-nothing-scanned', NOTHING_SCANNED_OUTPUT).bin,
    }).run({ type: 'codebase', identifier: 'tests/fixtures/scan' });

    expect(result.status).toBe('skipped');
    expect(result.reason).toContain('read no files');
    expect(result.reason).toContain('tests/ and vendor/');
  });

  it('completes with no findings when it read files and they were clean', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const result = await new OpenGrepScanner({ binary: stub('opengrep-clean', CLEAN_OUTPUT).bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    expect(result.status).toBe('completed');
    expect(result.findings).toEqual([]);
    expect(result.metadata).toMatchObject({ filesScanned: 2, resultCount: 0 });
  });
});

describe('betterleaks and bearer on empty and failed runs', () => {
  it('betterleaks reports failed when its binary exits non-zero', async () => {
    const bin = join(binDir, 'betterleaks-fails');
    writeFileSync(
      bin,
      `#!/bin/sh
if [ "$1" = "version" ]; then echo "1.10.1"; exit 0; fi
echo "source path does not exist" >&2
exit 1
`
    );
    chmodSync(bin, 0o755);

    const { BetterLeaksScanner } = await import('../../src/scanners/betterleaks.js');
    const result = await new BetterLeaksScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: '/no/such/tree',
    });

    expect(result.status).toBe('failed');
    // The reason carries the tool's own last stderr line, which is what an
    // operator would quote.
    expect(result.error ?? result.reason).toContain('source path does not exist');
    expect(result.failureKind).toBe('exit_nonzero');
  });

  it('bearer reads an empty report as a clean scan and a non-zero exit as a failure', async () => {
    const { BearerScanner } = await import('../../src/scanners/bearer.js');

    const clean = await new BearerScanner({ binary: stub('bearer-clean', '{}', 0, 'version').bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });
    expect(clean.status).toBe('completed');
    expect(clean.findings).toEqual([]);

    const { bin } = stub('bearer-fails', '', 2, 'version');
    const failed = await new BearerScanner({ binary: bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });
    expect(failed.status).toBe('failed');
    expect(failed.findings).toEqual([]);
  });

  it('treats a report that did not arrive as a failure, not as a clean scan', async () => {
    const { BearerScanner } = await import('../../src/scanners/bearer.js');

    // Bearer exits 0 for every one of these, and `{}` is the only document that
    // means "read the tree, found nothing".
    for (const [name, payload] of [
      ['bearer-empty-stdout', ''],
      ['bearer-truncated-json', '{"critical": ['],
      ['bearer-array', '[]'],
    ] as const) {
      const result = await new BearerScanner({ binary: stub(name, payload, 0, 'version').bin }).run({
        type: 'codebase',
        identifier: 'tests/fixtures/scan',
      });

      expect(result.status, name).toBe('failed');
      expect(result.findings, name).toEqual([]);
      // Failures carry their reason and the wrapper's classification.
      expect(result.error ?? result.reason, name).toBeTruthy();
      expect(result.failureKind, name).toBeDefined();
    }
  });
});
