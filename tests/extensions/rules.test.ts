/**
 * Rule collections: several rules in one document, under a top-level `rules` key.
 *
 * The cases that matter are the refusals. A collection that quietly dropped a
 * rule, converted a pattern this build cannot read, or answered clean without
 * reading a file of the declared language would be a policy half applied and
 * reported as the whole of it.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildContractDocument } from '../../src/contract/normalise.js';
import { commands } from '../../src/extensions/cli.js';
import { runHarness } from '../../src/extensions/harness.js';
import { parseRuleCollection } from '../../src/extensions/rules.js';
import { getParser } from '../../src/graph/languages.js';
import { loadCheckSet, runCheckSet } from '../../src/extensions/runner.js';
import type { Finding } from '../../src/orchestrator.js';
import { WILDCARD_DOCUMENT } from './fixtures.js';

const temporary: string[] = [];

async function tree(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-rules-'));
  temporary.push(directory);
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(directory, relative);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content, 'utf8');
  }
  return directory;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

const EVAL_RULES = `version: arniko.rules/1
rules:
  - id: acme/no-eval-call
    message: eval() runs its argument as code
    severity: high
    languages: [python]
    match:
      all:
        - kind: text
          pattern: 'eval\\s*\\('
    description: A call to eval executes attacker-controlled text.
    remediation: Use ast.literal_eval for data, or a parser for expressions.
    cwe: CWE-95
    examples:
      - name: eval-call
        files:
          app.py: |
            value = eval(user_input)
        expect:
          - file: app.py
            line: 1
      - name: parsed-value
        files:
          app.py: |
            value = json.loads(user_input)
        expect: []
`;

const TWO_RULES = `${EVAL_RULES}${EVAL_RULES.slice(EVAL_RULES.indexOf('  - id:')).replace('acme/no-eval-call', 'acme/no-shell-true')}`;

function ruleWith(extra: string): string {
  return `version: arniko.rules/1\nrules:\n  - id: acme/one-rule\n    message: one rule\n    severity: high\n    languages: [python]\n${extra}`;
}

describe('parsing a rule collection', () => {
  it('reads rules stored under the top-level rules key', () => {
    const result = parseRuleCollection(EVAL_RULES, 'acme.rules.yaml');
    expect(result.issues).toEqual([]);
    expect(result.collection?.rules).toHaveLength(1);
    const rule = result.collection?.rules[0];
    expect(rule?.id).toBe('acme/no-eval-call');
    expect(rule?.name).toBe('eval() runs its argument as code');
    expect(rule?.severity).toBe('high');
    expect(rule?.languages).toEqual(['py']);
    expect(rule?.match.all).toHaveLength(1);
    expect(rule?.targets.include).toContain('**/*.py');
    expect(rule?.description).toBe('A call to eval executes attacker-controlled text.');
    expect(rule?.remediation).toContain('ast.literal_eval');
    expect(rule?.cwe).toBe('CWE-95');
    expect(rule?.examples).toHaveLength(2);

    const several = parseRuleCollection(TWO_RULES, 'acme.rules.yaml');
    expect(several.issues).toEqual([]);
    expect(several.collection?.rules.map((entry) => entry.id)).toEqual(['acme/no-eval-call', 'acme/no-shell-true']);
  });

  it('refuses a document version this build does not read, and names the version', () => {
    const result = parseRuleCollection(EVAL_RULES.replace('arniko.rules/1', 'arniko.rules/2'), 'future.rules.yaml');
    expect(result.collection).toBeNull();
    expect(result.issues).toHaveLength(1);
    expect(result.issues[0]?.path).toBe('version');
    expect(result.issues[0]?.message).toContain('arniko.rules/2');
    expect(result.issues[0]?.message).toContain('arniko.rules/1');
  });

  it('refuses a collection without a top-level rules key, nested rule fields, an empty list or a duplicate id', () => {
    const noKey = parseRuleCollection('version: arniko.rules/1\nchecks: []\n', 'wrong-key.rules.yaml');
    expect(noKey.collection).toBeNull();
    expect(noKey.issues.some((issue) => issue.path === 'rules' && /top-level `rules` key/.test(issue.message))).toBe(true);
    const nested = parseRuleCollection(
      'version: arniko.rules/1\nrules:\n  - rule:\n      id: acme/nested\n      message: nested\n      severity: high\n      languages: [python]\n      match: {}\n',
      'nested.rules.yaml'
    );
    expect(nested.issues.some((issue) => /immediately below the `rules` key/.test(issue.message))).toBe(true);
    const empty = parseRuleCollection('version: arniko.rules/1\nrules: []\n', 'empty.rules.yaml');
    expect(empty.issues.some((issue) => issue.path === 'rules' && /at least one rule/.test(issue.message))).toBe(true);
    const duplicate = parseRuleCollection(TWO_RULES.replace('acme/no-shell-true', 'acme/no-eval-call'), 'duplicate.rules.yaml');
    expect(duplicate.issues.some((issue) => issue.path === 'rules.1.id' && issue.message.includes('acme/no-eval-call'))).toBe(true);
  });

  it('refuses advanced pattern syntax instead of converting it, and targets in place of languages', () => {
    for (const key of ['pattern', 'patterns', 'pattern-either', 'pattern-regex', 'metavariable-regex', 'mode']) {
      const result = parseRuleCollection(ruleWith(`    ${key}: 'eval(...)'\n`), `${key}.rules.yaml`);
      expect(result.collection).toBeNull();
      expect(result.issues.some((issue) => issue.path === `rules.0.${key}` && /not read/.test(issue.message))).toBe(true);
    }
    const targets = parseRuleCollection(
      ruleWith("    targets:\n      include: ['**/*.py']\n    match:\n      all:\n        - kind: text\n          pattern: eval\n"),
      'targets.rules.yaml'
    );
    expect(targets.issues.some((issue) => issue.path === 'rules.0.targets' && /languages/.test(issue.message))).toBe(true);
  });

  it('refuses a language this build does not read, an empty list, and a language named twice', () => {
    const unsupported = parseRuleCollection(EVAL_RULES.replace('languages: [python]', 'languages: [apex]'), 'apex.rules.yaml');
    expect(unsupported.collection).toBeNull();
    expect(unsupported.issues[0]?.path).toBe('rules.0.languages.0');
    expect(unsupported.issues[0]?.message).toMatch(/apex.*not supported.*python/);
    const unknown = parseRuleCollection(EVAL_RULES.replace('languages: [python]', 'languages: [cobol]'), 'cobol.rules.yaml');
    expect(unknown.issues[0]?.message).toMatch(/unknown language 'cobol'/);
    const empty = parseRuleCollection(EVAL_RULES.replace('languages: [python]', 'languages: []'), 'empty-lang.rules.yaml');
    expect(empty.issues.some((issue) => /at least one language/.test(issue.message))).toBe(true);
    const twice = parseRuleCollection(EVAL_RULES.replace('languages: [python]', 'languages: [python, py]'), 'twice.rules.yaml');
    expect(twice.issues.some((issue) => /named twice/.test(issue.message))).toBe(true);
  });

  it.each(['jsonnet', 'libsonnet'])('does not promise %s rule parsing from a graph-only native reader', (name) => {
    const result = parseRuleCollection(EVAL_RULES.replace('languages: [python]', `languages: [${name}]`), `${name}.rules.yaml`);
    expect(result.collection).toBeNull();
    expect(result.issues[0]?.path).toBe('rules.0.languages.0');
    expect(result.issues[0]?.message).toMatch(new RegExp(`${name}.*not supported.*python`));
  });

  it('refuses a rule with no condition, a pattern that does not compile, a misspelt key and name for message', () => {
    const empty = parseRuleCollection(ruleWith('    match: {}\n'), 'empty-match.rules.yaml');
    expect(empty.issues.some((issue) => issue.path.includes('match'))).toBe(true);
    const bad = parseRuleCollection(ruleWith("    match:\n      all:\n        - kind: text\n          pattern: '[unclosed'\n"), 'bad-regex.rules.yaml');
    expect(bad.issues.some((issue) => issue.path.includes('pattern'))).toBe(true);
    const typo = parseRuleCollection(EVAL_RULES.replace('severity: high', 'severty: high'), 'typo.rules.yaml');
    expect(typo.issues.map((issue) => issue.message).join(' ')).toMatch(/severity|unrecognized/i);
    const named = parseRuleCollection(EVAL_RULES.replace('    message:', '    name:'), 'named.rules.yaml');
    expect(named.issues.map((issue) => issue.message).join(' ')).toMatch(/message|unrecognized/i);
  });

  it('refuses an expected finding naming an absent file, a non-mapping and a YAML syntax error', () => {
    const wrongFile = parseRuleCollection(EVAL_RULES.replace('          - file: app.py\n            line: 1', '          - file: other.py\n            line: 1'), 'wrong-file.rules.yaml');
    expect(wrongFile.collection).toBeNull();
    expect(wrongFile.issues.map((issue) => issue.message).join(' ')).toMatch(/other\.py/);
    expect(parseRuleCollection('- just\n- a list\n', 'list.rules.yaml').issues[0]?.message).toMatch(/mapping/);
    expect(parseRuleCollection('version: arniko.rules/1\nrules: [unclosed\n', 'broken.rules.yaml').issues[0]?.message).toMatch(/does not parse/);
  });
});

describe('a rule collection in a bundle', () => {
  it('loads a rule collection and runs it over a target', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES });
    const target = await tree({ 'app.py': 'value = eval(user_input)\n' });
    const run = await runCheckSet(await loadCheckSet(bundle), target);

    expect(run.status).toBe('completed');
    expect(run.findings).toHaveLength(1);
    expect(run.findings[0]?.ruleId).toBe('acme/no-eval-call');
    expect(run.findings[0]?.location).toEqual({ file: 'app.py', line: 1 });
    expect(run.findings[0]?.severity).toBe('high');
    expect(run.findings[0]?.title).toBe('eval() runs its argument as code');
    expect(run.examined.files).toBe(1);
  });

  it('answers clean only after reading a file of the declared language', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES });
    const clean = await runCheckSet(await loadCheckSet(bundle), await tree({ 'app.py': 'value = json.loads(user_input)\n' }));
    expect(clean.status).toBe('completed');
    expect(clean.findings).toEqual([]);
    expect(clean.examined.files).toBe(1);

    const other = await runCheckSet(await loadCheckSet(bundle), await tree({ 'app.js': 'eval(userInput);\n' }));
    expect(other.status).toBe('skipped');
    expect(other.reason).toContain('python');
    expect(other.findings).toEqual([]);
    expect(other.examined.files).toBe(0);
  });

  it('refuses a bundle where a rule collection and a check document declare one id, and fails an invalid collection', async () => {
    const clash = await tree({
      'a.check.yaml': WILDCARD_DOCUMENT,
      'b.rules.yaml': EVAL_RULES.replace('acme/no-eval-call', 'acme/no-wildcard-action'),
    });
    expect((await loadCheckSet(clash)).issues.some((issue) => issue.message.includes('already declared'))).toBe(true);

    const invalid = await tree({ 'acme.rules.yaml': EVAL_RULES.replace('arniko.rules/1', 'arniko.rules/9') });
    const run = await runCheckSet(await loadCheckSet(invalid), await tree({ 'app.py': 'value = eval(user_input)\n' }));
    expect(run.status).toBe('failed');
    expect(run.reason).toContain('acme.rules.yaml');
    expect(run.checks).toEqual([]);
  });

  it('proves a rule collection rule with the harness and the check commands', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES });
    const target = await tree({ 'app.py': 'value = eval(user_input)\n' });
    const report = await runHarness(await loadCheckSet(bundle));
    expect(report.passed).toBe(true);
    expect(report.examples).toHaveLength(2);
    expect(await commands.lint([bundle], {})).toBe(0);
    expect(await commands.list([bundle], {})).toBe(0);
    expect(await commands.run([bundle], { target })).toBe(0);
  });

  it('reads a bash rule over .sh and .bash files and does not select .zsh', async () => {
    const bashRule = EVAL_RULES.replace('languages: [python]', 'languages: [bash]').replace("pattern: 'eval\\s*\\('", "pattern: 'eval\\s'");
    const bundle = await tree({ 'acme.rules.yaml': bashRule });
    const target = await tree({
      'deploy.sh': 'eval "$cmd"\n',
      'lib.bash': 'eval "$other"\n',
      'notes.zsh': 'eval "$zsh"\n',
    });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.findings.map((finding) => finding.location?.file)).toEqual(['deploy.sh', 'lib.bash']);
    expect(run.examined.files).toBe(2);
  });

  it('keeps the canonical relative path and a deterministic contract id across runs', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES });
    const target = await tree({ 'src/app.py': 'value = eval(user_input)\n' });
    const set = await loadCheckSet(bundle);
    const first = await runCheckSet(set, target);
    const second = await runCheckSet(set, target);
    const document = (run: typeof first) =>
      buildContractDocument({
        scanId: 'scan-rules',
        status: 'completed',
        target,
        findings: run.findings.map((finding): Finding => ({
          tool: finding.tool,
          severity: finding.severity,
          title: finding.title,
          description: finding.description,
          message: `${finding.title}: ${finding.description}`,
          file: finding.location?.file,
          line: finding.location?.line,
          rule: finding.ruleId,
          ruleId: finding.ruleId,
          evidence: typeof finding.evidence === 'string' ? finding.evidence : undefined,
        })),
        scanners: [{ tool: 'custom', status: 'completed', durationMs: 1, findings: run.findings.length }],
      });

    const one = document(first);
    const two = document(second);
    expect(one.findings).toHaveLength(1);
    expect(one.findings[0]?.location).toMatchObject({ file: 'src/app.py', line: 1 });
    expect(one.findings[0]?.id).toBe(two.findings[0]?.id);
    expect(first.findings.map((finding) => [finding.ruleId, finding.location, finding.severity, finding.title])).toEqual(
      second.findings.map((finding) => [finding.ruleId, finding.location, finding.severity, finding.title])
    );
  });
});

describe('author-assigned severity', () => {
  it('maps the author-assigned severity spellings to the native severity', () => {
    const spellings: Array<[string, string]> = [
      ['CRITICAL', 'critical'],
      ['HIGH', 'high'],
      ['MEDIUM', 'medium'],
      ['LOW', 'low'],
      ['ERROR', 'high'],
      ['WARNING', 'medium'],
      ['INFO', 'low'],
      ['critical', 'critical'],
      ['high', 'high'],
      ['medium', 'medium'],
      ['low', 'low'],
      ['info', 'info'],
    ];
    for (const [spelling, native] of spellings) {
      const result = parseRuleCollection(EVAL_RULES.replace('severity: high', `severity: ${spelling}`), 'severity.rules.yaml');
      expect(result.issues, spelling).toEqual([]);
      expect(result.collection?.rules[0]?.severity, spelling).toBe(native);
    }
  });

  it('refuses a mixed-case, unknown or non-string severity and names the accepted spellings', () => {
    for (const value of ['High', 'SEVERE', 'none', '']) {
      const result = parseRuleCollection(EVAL_RULES.replace('severity: high', `severity: '${value}'`), 'bad-severity.rules.yaml');
      expect(result.collection, value).toBeNull();
      const problem = result.issues.find((entry) => entry.path === 'rules.0.severity');
      expect(problem, value).toBeDefined();
      expect(problem?.message).toContain(`'${value}'`);
      expect(problem?.message).toMatch(/LOW, MEDIUM, HIGH or CRITICAL/);
      expect(problem?.message).toMatch(/ERROR, WARNING and INFO/);
    }
    const list = parseRuleCollection(EVAL_RULES.replace('severity: high', 'severity: [HIGH, LOW]'), 'list-severity.rules.yaml');
    expect(list.collection).toBeNull();
    expect(list.issues.some((entry) => entry.path === 'rules.0.severity')).toBe(true);
    const number = parseRuleCollection(EVAL_RULES.replace('severity: high', 'severity: 3'), 'number-severity.rules.yaml');
    expect(number.collection).toBeNull();
    expect(number.issues.some((entry) => entry.path === 'rules.0.severity')).toBe(true);
  });

  it('keeps the author-assigned severity on the finding and never derives risk or reachability from it', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES.replace('severity: high', 'severity: CRITICAL') });
    const target = await tree({ 'app.py': 'value = eval(user_input)\n' });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.findings).toHaveLength(1);
    expect(run.findings[0]?.severity).toBe('critical');

    const document = buildContractDocument({
      scanId: 'scan-severity',
      status: 'completed',
      target,
      findings: run.findings.map((finding): Finding => ({
        tool: finding.tool,
        severity: finding.severity,
        title: finding.title,
        description: finding.description,
        message: `${finding.title}: ${finding.description}`,
        file: finding.location?.file,
        line: finding.location?.line,
        rule: finding.ruleId,
        ruleId: finding.ruleId,
        evidence: typeof finding.evidence === 'string' ? finding.evidence : undefined,
      })),
      scanners: [{ tool: 'custom', status: 'completed', durationMs: 1, findings: run.findings.length }],
    });
    expect(document.findings).toHaveLength(1);
    expect(document.findings[0]?.severity).toBe('critical');
    expect(document.findings[0]?.state).toBe('present');
    expect(document.findings[0]?.stateSupport.kind).toBe('scanner_output');

    const legacy = await tree({ 'acme.rules.yaml': EVAL_RULES.replace('severity: high', 'severity: ERROR') });
    const legacyRun = await runCheckSet(await loadCheckSet(legacy), target);
    expect(legacyRun.findings[0]?.severity).toBe('high');

    const clean = await runCheckSet(await loadCheckSet(bundle), await tree({ 'app.py': 'value = json.loads(user_input)\n' }));
    expect(clean.status).toBe('completed');
    expect(clean.findings).toEqual([]);
  });
});

function pythonRule(pattern: string, flags?: string): string {
  return `version: arniko.rules/1
rules:
  - id: acme/one-rule
    message: one rule
    severity: high
    languages: [python]
    match:
      all:
        - kind: text
          pattern: '${pattern.replace(/'/g, "''")}'
${flags ? `          flags: ${flags}\n` : ''}`;
}

describe('language selection', () => {
  it('fails the check naming the language when the native parser cannot be loaded', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES });
    const target = await tree({ 'app.py': 'value = eval(user_input)\n' });
    const run = await runCheckSet(await loadCheckSet(bundle), target, {
      parserFor: async (lang) => {
        throw new Error(`no grammar for ${lang}`);
      },
    });
    expect(run.status).toBe('failed');
    expect(run.reason).toContain('python');
    expect(run.reason).toContain('no grammar for py');
    expect(run.findings).toEqual([]);
    expect(run.checks[0]?.status).toBe('failed');
    expect(run.checks[0]?.failureKind).toBe('internal');
  });

  it('fails the check with parse_error when a selected file does not parse as the declared language', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES });
    const broken = await runCheckSet(await loadCheckSet(bundle), await tree({ 'app.py': 'def broken(:\n  pass\n' }));
    expect(broken.status).toBe('failed');
    expect(broken.checks[0]?.failureKind).toBe('parse_error');
    expect(broken.reason).toContain('app.py');
    expect(broken.reason).toContain('python');
    expect(broken.findings).toEqual([]);

    const mixed = await runCheckSet(
      await loadCheckSet(bundle),
      await tree({ 'app.py': 'value = eval(user_input)\n', 'broken.py': 'def broken(:\n  pass\n' })
    );
    expect(mixed.status).toBe('failed');
    expect(mixed.checks[0]?.failureKind).toBe('parse_error');
    expect(mixed.reason).toContain('broken.py');
  });

  it('fails the check when a selected file cannot be read', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES });
    const target = await tree({ 'app.py': 'value = eval(user_input)\n' });
    const run = await runCheckSet(await loadCheckSet(bundle), target, { maxFileBytes: 1 });
    expect(run.status).toBe('failed');
    expect(run.reason).toContain('app.py');
    expect(run.findings).toEqual([]);
  });

  it('selects files by the native language identity and names the language when none matches', async () => {
    const tsBundle = await tree({ 'acme.rules.yaml': EVAL_RULES.replace('languages: [python]', 'languages: [typescript]') });
    const tsTarget = await tree({ 'app.tsx': 'const value = eval(input);\n', 'app.mts': 'const other = eval(input);\n' });
    const tsRun = await runCheckSet(await loadCheckSet(tsBundle), tsTarget);
    expect(tsRun.status).toBe('completed');
    expect(tsRun.findings.map((finding) => finding.location?.file)).toEqual(['app.mts', 'app.tsx']);
    expect(tsRun.examined.files).toBe(2);

    const cBundle = await tree({ 'acme.rules.yaml': EVAL_RULES.replace('languages: [python]', 'languages: [c]') });
    const headerOnly = await runCheckSet(await loadCheckSet(cBundle), await tree({ 'reader.h': 'int eval(const char *input);\n' }));
    expect(headerOnly.status).toBe('skipped');
    expect(headerOnly.reason).toContain('c');
    expect(headerOnly.examined.files).toBe(0);

    const cppBundle = await tree({ 'acme.rules.yaml': EVAL_RULES.replace('languages: [python]', 'languages: [cpp]') });
    const cppRun = await runCheckSet(await loadCheckSet(cppBundle), await tree({ 'reader.h': 'int eval(const char *input);\n' }));
    expect(cppRun.status).toBe('completed');
    expect(cppRun.findings).toHaveLength(1);
  });

  it('matches a text condition as a regular expression with its flags', async () => {
    const bundle = await tree({ 'acme.rules.yaml': pythonRule('os\\.system\\(', 'i') });
    const target = await tree({ 'app.py': 'OS.SYSTEM(cmd)\nosXsystem(cmd)\n' });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.findings.map((finding) => finding.location?.line)).toEqual([1]);
  });

  it('reports a text match inside a comment, a string, an interpolation or a shadowed scope', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES });
    const target = await tree({
      'comment.py': '# eval(user_input)\nvalue = 1\n',
      'string.py': 'text = "eval(user_input)"\n',
      'interpolated.py': 'text = f"{eval(user_input)}"\n',
      'scoped.py': 'def run(eval):\n    return eval(user_input)\n',
    });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.findings.map((finding) => [finding.location?.file, finding.location?.line])).toEqual([
      ['comment.py', 1],
      ['interpolated.py', 1],
      ['scoped.py', 2],
      ['string.py', 1],
    ]);
  });

  it('does not resolve an import alias in a text condition', async () => {
    const bundle = await tree({ 'acme.rules.yaml': pythonRule('os\\.system\\(') });
    const target = await tree({
      'direct.py': 'import os\nos.system(cmd)\n',
      'aliased.py': 'import os as o\no.system(cmd)\n',
    });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.findings.map((finding) => finding.location?.file)).toEqual(['direct.py']);
  });

  it('reads a lua rule with the native lua parser and does not refuse lua as unsupported', async () => {
    const bundle = await tree({
      'acme.rules.yaml': pythonRule('os\\.execute\\(').replace('languages: [python]', 'languages: [lua]'),
    });
    const target = await tree({ 'app.lua': 'local ok = os.execute(cmd)\n', 'app.py': 'os.execute(cmd)\n' });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.findings.map((finding) => finding.location?.file)).toEqual(['app.lua']);
    expect(run.examined.files).toBe(1);

    const refused = parseRuleCollection(EVAL_RULES.replace('languages: [python]', 'languages: [apex]'), 'apex.rules.yaml');
    expect(refused.issues[0]?.message).toContain('lua');
  });

  it('keeps the native identity of a rule finding', async () => {
    const bundle = await tree({ 'acme.rules.yaml': EVAL_RULES });
    const run = await runCheckSet(await loadCheckSet(bundle), await tree({ 'app.py': 'value = eval(user_input)\n' }));
    expect(run.findings[0]).toMatchObject({
      tool: 'custom',
      ruleId: 'acme/no-eval-call',
      category: 'extension',
      severity: 'high',
    });
    expect(run.checks[0]?.id).toBe('acme/no-eval-call');
  });
});

function multiRule(languages: string, pattern: string, flags?: string): string {
  return `version: arniko.rules/1
rules:
  - id: acme/multi-rule
    message: multi-language rule
    severity: high
    languages: [${languages}]
    match:
      all:
        - kind: text
          pattern: '${pattern.replace(/'/g, "''")}'
${flags ? `          flags: ${flags}\n` : ''}`;
}

describe('multiple-language search rules', () => {
  it('dispatches each language member separately and records a receipt for every member', async () => {
    const bundle = await tree({ 'acme.rules.yaml': multiRule('python, javascript', 'eval\\s*\\(') });
    const target = await tree({
      'app.py': 'value = eval(user_input)\n',
      'app.js': 'eval(userInput);\n',
      'other.rb': 'eval(user_input)\n',
    });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.findings.map((finding) => finding.location?.file)).toEqual(['app.js', 'app.py']);
    expect(run.examined.files).toBe(2);
    expect(run.checks[0]?.members?.map((member) => [member.language, member.status, member.examined.files, member.findings])).toEqual([
      ['python', 'completed', 1, 1],
      ['javascript', 'completed', 1, 1],
    ]);
  });

  it('names a member that had no file to read while another member completed', async () => {
    const bundle = await tree({ 'acme.rules.yaml': multiRule('python, javascript', 'eval\\s*\\(') });
    const target = await tree({ 'app.py': 'value = eval(user_input)\n' });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.findings).toHaveLength(1);
    expect(run.checks[0]?.reason).toContain('javascript');
    expect(run.checks[0]?.reason).toContain('no file in the target');
    expect(run.checks[0]?.members?.map((member) => [member.language, member.status])).toEqual([
      ['python', 'completed'],
      ['javascript', 'skipped'],
    ]);
  });

  it('fails the rule naming the member that failed and keeps the other member in the receipt', async () => {
    const bundle = await tree({ 'acme.rules.yaml': multiRule('python, javascript', 'eval\\s*\\(') });
    const target = await tree({
      'broken.py': 'def broken(:\n  pass\n',
      'app.js': 'eval(userInput);\n',
    });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('failed');
    expect(run.checks[0]?.failureKind).toBe('parse_error');
    expect(run.checks[0]?.reason).toContain('python');
    expect(run.checks[0]?.reason).toContain('broken.py');
    expect(run.findings.map((finding) => finding.location?.file)).toEqual(['app.js']);
    expect(run.checks[0]?.members?.map((member) => [member.language, member.status, member.findings])).toEqual([
      ['python', 'failed', 0],
      ['javascript', 'completed', 1],
    ]);
  });

  it('fails the rule naming the member whose native parser could not be loaded', async () => {
    const bundle = await tree({ 'acme.rules.yaml': multiRule('python, javascript', 'eval\\s*\\(') });
    const target = await tree({ 'app.py': 'value = eval(user_input)\n', 'app.js': 'eval(userInput);\n' });
    const run = await runCheckSet(await loadCheckSet(bundle), target, {
      parserFor: async (lang) => {
        if (lang === 'js') throw new Error('grammar unavailable');
        return getParser(lang);
      },
    });
    expect(run.status).toBe('failed');
    expect(run.checks[0]?.failureKind).toBe('internal');
    expect(run.checks[0]?.reason).toContain('javascript');
    expect(run.checks[0]?.reason).toContain('grammar unavailable');
    expect(run.checks[0]?.members?.map((member) => [member.language, member.status])).toEqual([
      ['python', 'completed'],
      ['javascript', 'failed'],
    ]);
    expect(run.findings.map((finding) => finding.location?.file)).toEqual(['app.py']);
  });

  it('refuses a mixture with an unsupported language, an invalid name, an empty set or a duplicate', () => {
    const unsupported = parseRuleCollection(
      EVAL_RULES.replace('languages: [python]', 'languages: [python, apex]'),
      'mixed-unsupported.rules.yaml'
    );
    expect(unsupported.collection).toBeNull();
    expect(
      unsupported.issues.some((issue) => issue.path === 'rules.0.languages.1' && /apex.*not supported/.test(issue.message))
    ).toBe(true);

    const invalid = parseRuleCollection(
      EVAL_RULES.replace('languages: [python]', 'languages: [python, cobol]'),
      'mixed-invalid.rules.yaml'
    );
    expect(invalid.collection).toBeNull();
    expect(
      invalid.issues.some((issue) => issue.path === 'rules.0.languages.1' && /unknown language 'cobol'/.test(issue.message))
    ).toBe(true);

    const empty = parseRuleCollection(EVAL_RULES.replace('languages: [python]', 'languages: []'), 'mixed-empty.rules.yaml');
    expect(empty.collection).toBeNull();
    expect(empty.issues.some((issue) => /at least one language/.test(issue.message))).toBe(true);

    const duplicate = parseRuleCollection(
      EVAL_RULES.replace('languages: [python]', 'languages: [python, py]'),
      'mixed-duplicate.rules.yaml'
    );
    expect(duplicate.collection).toBeNull();
    expect(duplicate.issues.some((issue) => /named twice/.test(issue.message))).toBe(true);
  });

  it('dispatches colliding extensions to exactly one member and never counts a file twice', async () => {
    const bundle = await tree({ 'acme.rules.yaml': multiRule('c, cpp', 'eval\\s*\\(') });
    const target = await tree({
      'a.c': 'int eval(const char *input);\n',
      'a.h': 'int eval(const char *input);\n',
    });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.examined.files).toBe(2);
    expect(run.findings.map((finding) => finding.location?.file)).toEqual(['a.c', 'a.h']);
    expect(run.checks[0]?.members?.map((member) => [member.language, member.examined.files, member.findings])).toEqual([
      ['c', 1, 1],
      ['cpp', 1, 1],
    ]);
  });

  it('reads a Unicode text condition in each member and keeps the comment boundary', async () => {
    const bundle = await tree({ 'acme.rules.yaml': multiRule('python, javascript', 'naïve\\s*\\(', 'u') });
    const target = await tree({
      'app.py': '# naïve(user_input)\nvalue = naïve(user_input)\n',
      'app.js': 'const x = naïve(userInput);\nconst y = naive(userInput);\n',
    });
    const run = await runCheckSet(await loadCheckSet(bundle), target);
    expect(run.status).toBe('completed');
    expect(run.findings.map((finding) => [finding.location?.file, finding.location?.line])).toEqual([
      ['app.js', 1],
      ['app.py', 1],
    ]);
    expect(run.checks[0]?.members?.map((member) => [member.language, member.findings])).toEqual([
      ['python', 1],
      ['javascript', 1],
    ]);
  });

  it('skips a multi-language rule when no member has a file, naming every member, and keeps the native identity', async () => {
    const bundle = await tree({ 'acme.rules.yaml': multiRule('python, javascript', 'eval\\s*\\(') });
    const run = await runCheckSet(await loadCheckSet(bundle), await tree({ 'app.rb': 'eval(user_input)\n' }));
    expect(run.status).toBe('skipped');
    expect(run.reason).toContain('python');
    expect(run.reason).toContain('javascript');
    expect(run.findings).toEqual([]);
    expect(run.checks[0]?.members?.map((member) => [member.language, member.status])).toEqual([
      ['python', 'skipped'],
      ['javascript', 'skipped'],
    ]);

    const found = await runCheckSet(await loadCheckSet(bundle), await tree({ 'app.py': 'value = eval(user_input)\n' }));
    expect(found.findings[0]).toMatchObject({ tool: 'custom', ruleId: 'acme/multi-rule', category: 'extension' });
  });
});
