import { describe, expect, it } from 'vitest';
import {
  buildFinding,
  evaluateDeclarative,
  type TextPattern,
} from '../../src/extensions/engine.js';
import type { FileSet } from '../../src/extensions/files.js';
import { parseRuleCollection } from '../../src/extensions/rules.js';
import type { DeclarativeCheck } from '../../src/extensions/types.js';

function memoryFiles(files: Readonly<Record<string, string>>): FileSet {
  const paths = Object.keys(files).sort();
  return {
    list: async () => paths,
    match: async () => paths.filter((file) => file.endsWith('.txt')),
    read: async (file: string) => {
      const content = files[file];
      if (content === undefined) throw new Error(`no in-memory fixture named ${file}`);
      return content;
    },
  } as unknown as FileSet;
}

const source = {
  id: 'acme/capture-display',
  name: 'received $INPUT; again $INPUT; literal $$INPUT',
  severity: 'high' as const,
  description: 'A native text capture fixture.',
};

function textData(
  message: string,
  metavariables?: Readonly<Record<string, string>>,
): { type: 'text'; pattern: TextPattern } {
  return {
    type: 'text',
    pattern: { message, ...(metavariables ? { metavariables } : {}) },
  };
}

function nativeCheck(message: string, pattern: string, captures = true): DeclarativeCheck {
  return {
    version: 'arniko.rules/1',
    id: source.id,
    name: message,
    severity: source.severity,
    description: source.description,
    targets: { include: ['**/*.txt'] },
    match: { all: [{ kind: 'text', pattern, captures }] },
  };
}

describe('text capture data at the finding boundary', () => {
  it('renders exact names repeatedly, writes $$ as a dollar, and keeps only the narrow excerpt', () => {
    const hit = {
      line: 3,
      evidence: 'eval(user_input)',
      data: textData(source.name, { INPUT: 'user_input' }),
    };
    const finding = buildFinding(source, 'src/app.py', hit);

    expect(finding.title).toBe('received user_input; again user_input; literal $INPUT');
    expect(finding.evidence).toBe('eval(user_input)');
    expect(finding.description).toBe(source.description);
    expect(finding.location).toEqual({ file: 'src/app.py', line: 3 });
    expect(finding).not.toHaveProperty('metadata');
    expect(finding.evidence).not.toContain('metavariables');
  });

  it('redacts source capture text and bounds the resulting title', () => {
    const secret = buildFinding(source, 'app.py', {
      evidence: '[redacted]',
      data: textData('received $TOKEN', { TOKEN: 'AKIAIOSFODNN7EXAMPLE' }),
    });
    expect(secret.title).toBe('received [redacted]');

    const long = buildFinding(source, 'app.py', {
      line: 1,
      evidence: 'bounded',
      data: textData('received $INPUT', { INPUT: 'short words '.repeat(40) }),
    });
    expect(long.title).toHaveLength(200);
    expect(long.title.endsWith('…')).toBe(true);
  });

  it('refuses an unknown whole reference instead of substituting a known prefix or an empty string', () => {
    const hit = {
      evidence: 'eval(user_input)',
      data: textData('received $INPUT_SUFFIX', { INPUT: 'user_input' }),
    };

    expect(() => buildFinding(source, 'app.py', hit)).toThrow(
      /\$INPUT_SUFFIX.*not a named capture/,
    );
  });

  it('keeps literal source messages for legacy hits and unrecognised future data variants', () => {
    expect(buildFinding(source, 'app.py', { line: 1, evidence: 'literal' }).title).toBe(
      source.name,
    );

    const futureHit = {
      line: 1,
      evidence: 'literal',
      data: {
        type: 'future',
        pattern: { message: 'must not replace the legacy title' },
      },
    } as unknown as Parameters<typeof buildFinding>[2];
    const finding = buildFinding(source, 'app.py', futureHit);
    expect(finding.title).toBe(source.name);
    expect(finding.evidence).toBe('literal');
  });
});

describe('capture-aware source evaluation', () => {
  it('renders a participating named capture without changing the stored line excerpt', async () => {
    const files = memoryFiles({ 'app.txt': 'value = eval(user_input)\n' });
    const check = nativeCheck(source.name, String.raw`eval\((?<INPUT>[a-z_]+)\)`);

    const outcome = await evaluateDeclarative(check, files);

    expect(outcome.status).toBe('completed');
    expect(outcome.findings).toHaveLength(1);
    expect(outcome.findings[0]?.title).toBe(
      'received user_input; again user_input; literal $INPUT',
    );
    expect(outcome.findings[0]?.evidence).toBe('value = eval(user_input)');
    expect(outcome.findings[0]?.evidence).not.toContain('trailing-boundary-token');
    expect(outcome.findings[0]).not.toHaveProperty('metadata');
    expect(outcome.examined.files).toBe(1);
  });

  it('accepts lowercase and underscore-led names from the shared identifier grammar', () => {
    const finding = buildFinding(source, 'app.py', {
      evidence: 'eval(lower)',
      data: textData('$lower / $_UPPER: $$lower', {
        lower: 'lower',
        _UPPER: 'UPPER',
      }),
    });
    expect(finding.title).toBe('lower / UPPER: $lower');
  });

  it('uses only actual named groups, including names inherited by plain objects', () => {
    const captured = buildFinding(source, 'app.py', {
      evidence: 'bound',
      data: textData(
        '$__proto__ and $constructor',
        Object.fromEntries([
          ['__proto__', 'prototype text'],
          ['constructor', 'constructor text'],
        ]),
      ),
    });
    expect(captured.title).toBe('prototype text and constructor text');

    expect(() =>
      buildFinding(source, 'app.py', {
        evidence: 'not bound',
        data: textData('$constructor', {}),
      }),
    ).toThrow(/\$constructor.*not a named capture/);
  });

  it('keeps $$ literal without recursively substituting the resulting $NAME', () => {
    const hit = {
      line: 1,
      evidence: 'literal',
      data: textData('escaped $$INPUT', { INPUT: 'user_input' }),
    };
    expect(buildFinding(source, 'app.py', hit).title).toBe('escaped $INPUT');
  });

  it('treats capture text as data even when it contains replacement-pattern tokens', async () => {
    const files = memoryFiles({ 'app.txt': "eval('$& $` $' $$ $INPUT')\n" });
    const check = nativeCheck('received $INPUT', String.raw`eval\((?<INPUT>.+)\)$`);
    const outcome = await evaluateDeclarative(check, files);

    expect(outcome.status).toBe('completed');
    expect(outcome.findings[0]?.title).toBe("received '$& $` $' $$ $INPUT'");
  });

  it('keeps $NAME and $$ literal when the condition does not opt into capture display', async () => {
    const files = memoryFiles({ 'app.txt': 'value = eval(user_input)\n' });
    const check = nativeCheck(source.name, String.raw`eval\((?<INPUT>[a-z_]+)\)`, false);

    const outcome = await evaluateDeclarative(check, files);

    expect(outcome.status).toBe('completed');
    expect(outcome.findings[0]?.title).toBe(source.name);
    expect(outcome.examined.files).toBe(1);
  });

  it('selects the matched capture-owning condition instead of an earlier legacy match', async () => {
    const check = nativeCheck('received $INPUT', String.raw`eval\((?<INPUT>[a-z_]+)\)`);
    check.match.all = [
      { kind: 'text', pattern: '^prefix = value$' },
      {
        kind: 'text',
        pattern: String.raw`eval\((?<INPUT>[a-z_]+)\)`,
        captures: true,
      },
    ];
    const outcome = await evaluateDeclarative(
      check,
      memoryFiles({ 'app.txt': 'prefix = value\neval(user_input)\n' }),
    );

    expect(outcome.status).toBe('completed');
    expect(outcome.findings[0]?.title).toBe('received user_input');
    expect(outcome.findings[0]?.location).toEqual({ file: 'app.txt', line: 2 });
  });

  it('keeps a literal template with no capture reference intact apart from the $$ escape', async () => {
    const files = memoryFiles({ 'app.txt': 'eval(user_input)\n' });
    const check = nativeCheck(
      '100% literal $9; cost $$INPUT',
      String.raw`eval\((?<INPUT>[a-z_]+)\)`,
    );

    const outcome = await evaluateDeclarative(check, files);

    expect(outcome.findings[0]?.title).toBe('100% literal $9; cost $INPUT');
  });

  it('fails visibly when an optional capture does not participate, after examining the file', async () => {
    const files = memoryFiles({ 'app.txt': 'return true\n' });
    const check = nativeCheck(
      'received $INPUT',
      String.raw`eval\((?<INPUT>[a-z_]+)\)|return\s+true`,
    );

    const outcome = await evaluateDeclarative(check, files);

    expect(outcome.status).toBe('failed');
    expect(outcome.reason).toContain('$INPUT');
    expect(outcome.reason).toContain('app.txt');
    expect(outcome.findings).toEqual([]);
    expect(outcome.examined).toEqual({ files: 1, documents: 0 });
  });

  it('fails visibly for an unvalidated unknown reference rather than rendering it blank', async () => {
    const files = memoryFiles({ 'app.txt': 'eval(user_input)\n' });
    const check = nativeCheck('received $MISSING', String.raw`eval\((?<INPUT>[a-z_]+)\)`);

    const outcome = await evaluateDeclarative(check, files);

    expect(outcome.status).toBe('failed');
    expect(outcome.reason).toContain('$MISSING');
    expect(outcome.findings).toEqual([]);
    expect(outcome.examined.files).toBe(1);
  });
});

describe('the public native collection interface', () => {
  it('loads the public rule without capture opt-in and retains its legacy literal display', async () => {
    const document = JSON.stringify({
      version: 'arniko.rules/1',
      rules: [
        {
          id: source.id,
          message: source.name,
          severity: 'high',
          languages: ['python'],
          match: {
            all: [{ kind: 'text', pattern: String.raw`eval\((?<INPUT>[a-z_]+)\)` }],
          },
        },
      ],
    });
    const loaded = parseRuleCollection(document, 'memory.rules.json');
    expect(loaded.issues).toEqual([]);
    const rule = loaded.collection?.rules[0];
    expect(rule).toBeDefined();
    if (!rule) throw new Error('the native capture rule did not load');

    const files = memoryFiles({ 'app.py': 'value = eval(user_input)\n' });
    const outcome = await evaluateDeclarative(rule, files);

    expect(outcome.status).toBe('completed');
    expect(outcome.findings).toHaveLength(1);
    expect(outcome.findings[0]?.title).toBe(source.name);
    expect(outcome.findings[0]?.evidence).toBe('value = eval(user_input)');
    expect(outcome.examined.files).toBe(1);
  });
});

describe('capture display at load time', () => {
  it('accepts captures: true in a rule collection and renders the matched value', async () => {
    const document = JSON.stringify({
      version: 'arniko.rules/1',
      rules: [
        {
          id: source.id,
          message: 'received $INPUT',
          severity: 'high',
          languages: ['python'],
          match: { all: [{ kind: 'text', pattern: String.raw`eval\((?<INPUT>[a-z_]+)\)`, captures: true }] },
        },
      ],
    });
    const loaded = parseRuleCollection(document, 'capture.rules.json');
    expect(loaded.issues).toEqual([]);
    const rule = loaded.collection?.rules[0];
    if (!rule) throw new Error('the capture rule did not load');
    expect(rule.match.all?.[0]?.captures).toBe(true);

    const outcome = await evaluateDeclarative(rule, memoryFiles({ 'app.py': 'value = eval(user_input)\n' }));
    expect(outcome.status).toBe('completed');
    expect(outcome.findings[0]?.title).toBe('received user_input');
  });

  it('refuses an unknown $NAME and a capture condition with no named group at load', () => {
    const base = {
      version: 'arniko.rules/1',
      rules: [
        {
          id: source.id,
          message: 'received $MISSING',
          severity: 'high',
          languages: ['python'],
          match: { all: [{ kind: 'text', pattern: String.raw`eval\((?<INPUT>[a-z_]+)\)`, captures: true }] },
        },
      ],
    };
    const unknown = parseRuleCollection(JSON.stringify(base), 'unknown-ref.rules.json');
    expect(unknown.collection).toBeNull();
    expect(unknown.issues.some((issue) => issue.path === 'rules.0.message' && /\$MISSING.*not a named capture/.test(issue.message))).toBe(true);

    const noGroup = structuredClone(base);
    noGroup.rules[0]!.message = 'literal';
    noGroup.rules[0]!.match.all[0]!.pattern = 'eval\\([a-z_]+\\)';
    const group = parseRuleCollection(JSON.stringify(noGroup), 'no-group.rules.json');
    expect(group.collection).toBeNull();
    expect(group.issues.some((issue) => issue.path === 'rules.0.match.all.0.captures' && /no named capture group/.test(issue.message))).toBe(true);

    const wrongType = structuredClone(base);
    wrongType.rules[0]!.message = 'literal';
    (wrongType.rules[0]!.match.all[0] as Record<string, unknown>).captures = 'yes';
    const type = parseRuleCollection(JSON.stringify(wrongType), 'wrong-type.rules.json');
    expect(type.collection).toBeNull();
    expect(type.issues.some((issue) => issue.path === 'rules.0.match.all.0.captures')).toBe(true);
  });

  it('accepts captures: true in a check document and refuses an unbound $NAME at name', async () => {
    const { parseCheckDocument } = await import('../../src/extensions/spec.js');
    const check = {
      version: 'arniko.check/1',
      id: source.id,
      name: 'received $INPUT',
      severity: 'high',
      description: 'A native text capture fixture.',
      targets: { include: ['**/*.txt'] },
      match: { all: [{ kind: 'text', pattern: String.raw`eval\((?<INPUT>[a-z_]+)\)`, captures: true }] },
    };
    const parsed = parseCheckDocument(JSON.stringify(check), 'capture.check.json');
    expect(parsed.issues).toEqual([]);
    expect(parsed.check?.match.all?.[0]?.captures).toBe(true);
    if (!parsed.check) throw new Error('the capture check did not load');
    const outcome = await evaluateDeclarative(parsed.check, memoryFiles({ 'app.txt': 'eval(user_input)\n' }));
    expect(outcome.findings[0]?.title).toBe('received user_input');

    const unbound = parseCheckDocument(JSON.stringify({ ...check, name: 'received $OTHER' }), 'unbound.check.json');
    expect(unbound.check).toBeNull();
    expect(unbound.issues.some((issue) => issue.path === 'name' && /\$OTHER.*not a named capture/.test(issue.message))).toBe(true);
  });
});
