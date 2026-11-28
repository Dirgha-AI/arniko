/**
 * A finding is its location and its rule, not the pack that reported it.
 *
 * The adapter runs one invocation per rule source, so two sources that report
 * one rule id report the same match twice. That is how one result came back as
 * two findings: every format doubled its count, the risk score weighted it
 * twice, and the gate counted two where the scanner reported one.
 *
 * Our own packs no longer overlap — `e15ac48` removed the one rule they shared
 * and `rule-ids-unique.test.ts` holds the rest apart — so the stubs below stand
 * in for the sources the product does not write: a registry set, and two
 * operator directories that cover the same rule. The last case is proven on the
 * real engine rather than a stub.
 *
 * These tests hold both halves at once. The double claim collapses, and every
 * case where collapsing would hide a real finding — another file, another line,
 * another weakness, or one pack reporting more matches than the other — does not.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'child_process';
import { chmodSync, cpSync, existsSync, mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const hasBinary = (name: string): boolean => {
  try {
    execFileSync('which', [name], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
};

let binDir: string;

beforeAll(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-claim-bins-'));
});

/**
 * A binary that answers its version probe and replays one payload per
 * `--config` it was given, in the shape `rule-provenance.test.ts` uses.
 */
function stub(name: string, bySource: Record<string, string>): string {
  const bin = join(binDir, name);
  const cases = Object.entries(bySource)
    .map(([marker, payload]) => {
      const tag = marker.replace(/[^a-z0-9]/gi, '_');
      return `  *${marker}*)
    cat <<'PAYLOAD_${tag}'
${payload}
PAYLOAD_${tag}
    ;;
`;
    })
    .join('');
  writeFileSync(
    bin,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
args="$*"
case "$args" in
${cases}  *)
    # A pack the test did not name answers an empty run, which is what a real
    # pack that matches nothing in this tree reports. Without it a new default
    # pack would read as a failed scanner rather than as a pack finding nothing.
    cat <<'PAYLOAD_NONE'
{"version":"2.0.0","results":[],"errors":[],"paths":{"scanned":[]}}
PAYLOAD_NONE
    ;;
esac
exit 0
`
  );
  chmodSync(bin, 0o755);
  return bin;
}

interface ResultOptions {
  checkId?: string;
  file?: string;
  line?: number;
  column?: number;
  severity?: string;
  cwe?: string | string[];
  message?: string;
  fingerprint?: string;
}

/** One opengrep result. The fingerprint defaults to the scanner's own shape. */
function result(options: ResultOptions): string {
  const { checkId = 'arniko.path-traversal.python', file = 'app/notes.py', line = 14 } = options;
  return JSON.stringify({
    check_id: checkId,
    path: file,
    start: { line, col: options.column ?? 1 },
    end: { line, col: (options.column ?? 1) + 1 },
    extra: {
      severity: options.severity ?? 'ERROR',
      message: options.message ?? 'request data is used as a filesystem path',
      lines: 'open(os.path.join("/srv/notes", name))',
      fingerprint: options.fingerprint ?? `${checkId}:${file}:${line}`,
      metadata: { cwe: options.cwe ?? ['CWE-22'], category: 'security' },
    },
  });
}

function report(results: string[], scanned: string[] = ['app/notes.py']): string {
  return `{"version":"2.0.0","results":[${results.join(',')}],"errors":[],"paths":{"scanned":${JSON.stringify(scanned)}}}`;
}

const TRAVERSAL = 'rules.first-party.arniko.path-traversal.python';
const TRAVERSAL_WEB = 'rules.python-web.arniko.path-traversal.python';

/** Both packs claim one rule id at one line, which is the reported defect. */
function twoPacksClaimingOneMatch(prefix: string): string {
  return stub(`${prefix}-both`, {
    'rules/first-party': report([result({ checkId: TRAVERSAL, severity: 'WARNING', cwe: 'CWE-22' })]),
    'rules/python-web': report([result({ checkId: TRAVERSAL_WEB, cwe: ['CWE-22'] })]),
  });
}

describe('two packs claiming one rule id report one finding', () => {
  it('keeps one finding where the packs run in the default order', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = twoPacksClaimingOneMatch('claim-default');

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.status).toBe('completed');
    expect(scanned.findings).toHaveLength(1);
    expect(scanned.findings[0]?.ruleId).toBe('arniko.path-traversal.python');
    expect(scanned.metadata?.['resultCount']).toBe(1);
    // The sources reported two results between them and the scan kept one, and
    // the arithmetic is on the record rather than left for a reader to notice.
    expect(scanned.metadata?.['duplicatesMerged']).toBe(1);
  });

  it('counts the same with two packs as with one', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const both = twoPacksClaimingOneMatch('claim-count-both');
    const coreOnly = stub('claim-count-one', {
      'rules/first-party': report([result({ checkId: TRAVERSAL })]),
      // The second source still runs and finds nothing: a stub that answered
      // only the first would make the second look like a failure.
      'rules/python-web': report([]),
    });

    const withBoth = await new OpenGrepScanner({ binary: both }).run({ type: 'codebase', identifier: 'app' });
    const withOne = await new OpenGrepScanner({ binary: coreOnly }).run({ type: 'codebase', identifier: 'app' });

    expect(withOne.findings).toHaveLength(1);
    expect(withBoth.findings).toHaveLength(withOne.findings.length);
  });

  it('records every pack that claimed it, sorted, with the first as ruleSource', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const { firstPartyRulesDir } = await import('../../src/scanners/ruleSources.js');
    const bin = twoPacksClaimingOneMatch('claim-sources');

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });
    const finding = scanned.findings[0];

    expect(finding?.ruleSource?.id).toBe('arniko-core');
    expect(finding?.ruleSources?.map((source) => source.id)).toEqual(['arniko-core', 'arniko-python-web']);
    expect(finding?.ruleSources?.[0]?.ref).toBe(firstPartyRulesDir());
    expect(finding?.ruleSources?.[1]?.ref).toContain('rules/python-web');
    // A legal review reads one licence per pack, not a merged one.
    for (const source of finding?.ruleSources ?? []) {
      expect(source.origin).toBe('first-party');
      expect(source.licence).toBe('Apache-2.0 OR MPL-2.0');
    }
  });

  it('gives a finding one pack claimed a list of that one pack', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = stub('claim-single', {
      'rules/first-party': report([result({ checkId: TRAVERSAL })]),
      'rules/python-web': report([]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings[0]?.ruleSources?.map((source) => source.id)).toEqual(['arniko-core']);
  });

  it('takes the stronger severity when the packs disagree about it', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = stub('claim-severity', {
      // The shared pack calls this a warning; the Python web pack calls the same
      // defect an error. A defect two packs disagree about is the more serious one.
      'rules/first-party': report([result({ checkId: TRAVERSAL, severity: 'WARNING' })]),
      'rules/python-web': report([result({ checkId: TRAVERSAL_WEB, severity: 'ERROR' })]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(1);
    expect(scanned.findings[0]?.severity).toBe('high');
  });
});

describe('a source named twice runs once', () => {
  it('plans one entry for a pack the operator listed twice', async () => {
    const { resolveRulePlan } = await import('../../src/scanners/opengrep.js');

    const plan = resolveRulePlan({ rules: ['arniko-core', 'arniko-core'] }, {});

    expect(plan.used.map((planned) => planned.source.id)).toEqual(['arniko-core']);
  });

  it('reports what a pack named twice finds once', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const { firstPartyRulesDir } = await import('../../src/scanners/ruleSources.js');
    const bin = stub('claim-duplicate-source', {
      'rules/first-party': report([result({ checkId: TRAVERSAL })]),
      'rules/python-web': report([]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin, rules: ['arniko-core', 'arniko-core'] }).run({
      type: 'codebase',
      identifier: 'app',
    });

    expect(scanned.findings).toHaveLength(1);
    expect(scanned.metadata?.['ruleSources']).toEqual([{ id: 'arniko-core', locator: firstPartyRulesDir(), findings: 1 }]);
    expect(scanned.metadata?.['duplicatesMerged']).toBeUndefined();
  });
});

describe('the result does not depend on which pack the operator listed first', () => {
  it('produces the same ids and the same provenance in either order', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = twoPacksClaimingOneMatch('claim-order');

    const forward = await new OpenGrepScanner({ binary: bin, rules: ['arniko-core', 'arniko-python-web'] }).run({
      type: 'codebase',
      identifier: 'app',
    });
    const reverse = await new OpenGrepScanner({ binary: bin, rules: ['arniko-python-web', 'arniko-core'] }).run({
      type: 'codebase',
      identifier: 'app',
    });

    expect(forward.findings.map((finding) => finding.id)).toEqual(reverse.findings.map((finding) => finding.id));
    expect(forward.findings.map((finding) => finding.ruleSources?.map((source) => source.id))).toEqual(
      reverse.findings.map((finding) => finding.ruleSources?.map((source) => source.id))
    );
    // The canonical claimant's fields, not the first pack to run.
    expect(reverse.findings[0]?.ruleSource?.id).toBe('arniko-core');
  });

  it('produces the same ids across a repeated run', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = twoPacksClaimingOneMatch('claim-repeat');
    const scanner = new OpenGrepScanner({ binary: bin });

    const first = await scanner.run({ type: 'codebase', identifier: 'app' });
    const second = await scanner.run({ type: 'codebase', identifier: 'app' });

    expect(first.findings.map((finding) => finding.id)).toEqual(second.findings.map((finding) => finding.id));
  });
});

describe('nothing that is a real second finding is collapsed', () => {
  it('keeps the same rule in two files apart', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = stub('claim-files', {
      'rules/first-party': report([result({ checkId: TRAVERSAL, file: 'app/a.py', line: 14 })]),
      'rules/python-web': report([result({ checkId: TRAVERSAL_WEB, file: 'app/b.py', line: 14 })]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(2);
    expect(scanned.metadata?.['duplicatesMerged']).toBeUndefined();
  });

  it('keeps the same rule on two lines of one file apart', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = stub('claim-lines', {
      'rules/first-party': report([result({ checkId: TRAVERSAL, line: 14 })]),
      'rules/python-web': report([result({ checkId: TRAVERSAL_WEB, line: 21 })]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(2);
    expect(scanned.findings.map((finding) => finding.location?.line).sort()).toEqual([14, 21]);
  });

  it('keeps two CWEs on one line apart', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = stub('claim-cwe', {
      'rules/first-party': report([result({ checkId: TRAVERSAL, cwe: 'CWE-22' })]),
      'rules/python-web': report([result({ checkId: TRAVERSAL_WEB, cwe: ['CWE-89'] })]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(2);
  });

  it('keeps a named CWE apart from no CWE at all', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = stub('claim-no-cwe', {
      'rules/first-party': report([result({ checkId: TRAVERSAL, cwe: 'CWE-22' })]),
      'rules/python-web': report([result({ checkId: TRAVERSAL_WEB, cwe: [] })]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(2);
  });

  it('treats one CWE written two ways as the same weakness', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = stub('claim-cwe-spelling', {
      // The shared pack writes the identifier; the Python web pack writes the
      // identifier and its description. That is one weakness, not two.
      'rules/first-party': report([result({ checkId: TRAVERSAL, cwe: 'CWE-22' })]),
      'rules/python-web': report([
        result({ checkId: TRAVERSAL_WEB, cwe: ['CWE-22: Improper Limitation of a Pathname to a Restricted Directory'] }),
      ]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(1);
  });

  it('keeps two sinks one pack reports on one line apart', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = stub('claim-two-sinks', {
      // One pack, one rule, one line, two matches. They are two findings.
      'rules/first-party': report([
        result({ checkId: TRAVERSAL, line: 14, fingerprint: 'sink-one_0', column: 5 }),
        result({ checkId: TRAVERSAL, line: 14, fingerprint: 'sink-two_0', column: 17 }),
      ]),
      'rules/python-web': report([]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(2);
    expect(scanned.findings.map((finding) => finding.id).sort()).toEqual(['sink-one_0', 'sink-two_0']);
  });

  it('merges nothing when one pack reports two matches for the key and the other reports one', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    // The shape that pairing by arrival order gets wrong. The shared rule sees
    // `request.args.get`; the web pack's wider source list also sees
    // `request.headers.get`, so both sinks reach it and only one reaches the
    // shared rule. Nothing says which of the web pack's two matches the shared
    // pack's one is, so all three are findings and none claims a merge.
    const bin = stub('claim-uneven', {
      'rules/first-party': report([result({ checkId: TRAVERSAL, line: 11, column: 17, fingerprint: 'sink-b_0' })]),
      'rules/python-web': report([
        result({ checkId: TRAVERSAL_WEB, line: 11, column: 10, fingerprint: 'sink-a_0' }),
        result({ checkId: TRAVERSAL_WEB, line: 11, column: 22, fingerprint: 'sink-b_0' }),
      ]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(3);
    expect(scanned.findings.map((finding) => finding.id).sort()).toEqual(['sink-a_0', 'sink-b_0', 'sink-b_0']);
    for (const finding of scanned.findings) {
      expect(finding.ruleSources?.map((source) => source.id)).toEqual([finding.ruleSource?.id]);
    }
    expect(scanned.metadata?.['duplicatesMerged']).toBeUndefined();
    expect(scanned.metadata?.['resultCount']).toBe(3);
  });

  it('merges when the packs list the same weakness in a different order', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const bin = stub('claim-cwe-order', {
      'rules/first-party': report([result({ checkId: TRAVERSAL, cwe: ['CWE-22', 'CWE-73'] })]),
      'rules/python-web': report([result({ checkId: TRAVERSAL_WEB, cwe: ['CWE-73', 'CWE-22'] })]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(1);
    expect(scanned.findings[0]?.ruleSources?.map((source) => source.id)).toEqual(['arniko-core', 'arniko-python-web']);
  });

  it('merges two packs that name one weakness and several, when they agree on the one', async () => {
    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    // The shipped pair: `CWE-22` alone against `CWE-22` and `CWE-73`. Requiring
    // the lists to be equal would leave this pair duplicated in production.
    const bin = stub('claim-cwe-superset', {
      'rules/first-party': report([result({ checkId: TRAVERSAL, cwe: ['CWE-22'] })]),
      'rules/python-web': report([result({ checkId: TRAVERSAL_WEB, cwe: ['CWE-22', 'CWE-73'] })]),
    });

    const scanned = await new OpenGrepScanner({ binary: bin }).run({ type: 'codebase', identifier: 'app' });

    expect(scanned.findings).toHaveLength(1);
  });
});

describe('the merged finding survives into the contract document', () => {
  it('carries the full claimant list and still validates', async () => {
    const { normaliseScan } = await import('../../src/contract/normalise.js');

    const document = await normaliseScan({
      scanId: 'scan-claim',
      status: 'completed',
      target: 'app',
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [
        {
          tool: 'opengrep',
          severity: 'high',
          title: 'arniko.path-traversal.python',
          description: 'request data is used as a filesystem path',
          message: 'arniko.path-traversal.python: request data is used as a filesystem path',
          file: 'app/notes.py',
          line: 14,
          ruleId: 'arniko.path-traversal.python',
          cwe: 'CWE-22',
          ruleSource: {
            id: 'arniko-core',
            origin: 'first-party',
            licence: 'Apache-2.0 OR MPL-2.0',
            redistributable: true,
            commercialUse: true,
            ref: 'rules/first-party',
          },
          ruleSources: [
            {
              id: 'arniko-core',
              origin: 'first-party',
              licence: 'Apache-2.0 OR MPL-2.0',
              redistributable: true,
              commercialUse: true,
              ref: 'rules/first-party',
            },
            {
              id: 'arniko-python-web',
              origin: 'first-party',
              licence: 'Apache-2.0 OR MPL-2.0',
              redistributable: true,
              commercialUse: true,
              ref: 'rules/python-web',
            },
          ],
        },
      ],
      validate: true,
    });

    // Validating is the assertion: `additionalProperties: false` on the finding
    // means a field the schema does not document fails the document.
    expect(document.findings).toHaveLength(1);
    expect(document.findings[0]?.ruleSource?.id).toBe('arniko-core');
    expect(document.findings[0]?.ruleSources?.map((source) => source.id)).toEqual(['arniko-core', 'arniko-python-web']);
    // One finding, so one row in the counts every format prints.
    expect(document.findings[0]?.severity).toBe('high');
  });

  it('writes ruleSource from the first claimant, so the two fields cannot disagree', async () => {
    const { normaliseScan } = await import('../../src/contract/normalise.js');
    const provenance = (id: string, ref: string) => ({
      id,
      origin: 'first-party' as const,
      licence: 'Apache-2.0 OR MPL-2.0',
      redistributable: true,
      commercialUse: true,
      ref,
    });

    const document = await normaliseScan({
      scanId: 'scan-claim-order',
      status: 'completed',
      target: 'app',
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [
        {
          tool: 'opengrep',
          severity: 'high',
          title: 'arniko.path-traversal.python',
          description: 'request data is used as a filesystem path',
          message: 'arniko.path-traversal.python: request data is used as a filesystem path',
          file: 'app/notes.py',
          line: 14,
          ruleId: 'arniko.path-traversal.python',
          cwe: 'CWE-22',
          // A caller that names the wrong one as canonical: the document keeps
          // the two fields in step anyway, which is what the schema promises.
          ruleSource: provenance('arniko-python-web', 'rules/python-web'),
          ruleSources: [provenance('arniko-python-web', 'rules/python-web'), provenance('arniko-core', 'rules/first-party')],
        },
      ],
      validate: true,
    });

    expect(document.findings[0]?.ruleSource?.id).toBe('arniko-core');
    expect(document.findings[0]?.ruleSources?.map((source) => source.id)).toEqual(['arniko-core', 'arniko-python-web']);
  });

  it('gives a single-source finding a one-entry list, and a ruleless scanner null', async () => {
    const { normaliseScan } = await import('../../src/contract/normalise.js');

    const document = await normaliseScan({
      scanId: 'scan-claim-single',
      status: 'completed',
      target: 'app',
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [
        {
          tool: 'opengrep',
          severity: 'medium',
          title: 'arniko.sql-injection.python',
          description: 'request data reaches a query',
          message: 'arniko.sql-injection.python: request data reaches a query',
          file: 'app/db.py',
          line: 9,
          ruleId: 'arniko.sql-injection.python',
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

    const opengrep = document.findings.find((finding) => finding.scanner === 'opengrep');
    const dependency = document.findings.find((finding) => finding.scanner === 'trivy');
    expect(opengrep?.ruleSources?.map((source) => source.id)).toEqual(['arniko-core']);
    expect(dependency?.ruleSources).toBeNull();
  });
});

describe('the real engine finds one finding where two packs claimed it', () => {
  it.skipIf(!hasBinary('opengrep'))(
    'reports one traversal once when two rule directories both contain the rule',
    async () => {
      const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
      const { firstPartyRulesDir } = await import('../../src/scanners/ruleSources.js');

      // Two operator rule directories that overlap, which is how an install
      // that keeps a copy beside the shipped pack looks to the adapter. The
      // engine runs once per directory and reports the match once per run.
      const copy = mkdtempSync(join(tmpdir(), 'arniko-claim-rules-'));
      cpSync(firstPartyRulesDir(), copy, { recursive: true });
      const tree = mkdtempSync(join(tmpdir(), 'arniko-claim-tree-'));
      writeFileSync(
        join(tree, 'notes.py'),
        [
          'from flask import Flask, request',
          'import os',
          '',
          'app = Flask(__name__)',
          '',
          '',
          '@app.route("/notes")',
          'def read_note():',
          '    name = request.args.get("name")',
          '    with open(os.path.join("/srv/notes", name)) as handle:',
          '        return handle.read()',
          '',
        ].join('\n')
      );

      const scanned = await new OpenGrepScanner({ rules: [copy, firstPartyRulesDir()] }).run({
        type: 'codebase',
        identifier: tree,
      });

      expect(scanned.status).toBe('completed');
      const traversal = scanned.findings.filter((finding) => finding.ruleId === 'arniko.path-traversal.python');
      expect(traversal).toHaveLength(1);
      expect(traversal[0]?.ruleSources).toHaveLength(2);
      expect(new Set(traversal[0]?.ruleSources?.map((source) => source.ref))).toEqual(new Set([copy, firstPartyRulesDir()]));
    },
    120_000
  );

  it.skipIf(!hasBinary('opengrep'))(
    'scans one traversal with both shipped packs and reports it once',
    async () => {
      const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
      const { DEFAULT_RULE_SOURCES } = await import('../../src/scanners/ruleSources.js');

      const tree = mkdtempSync(join(tmpdir(), 'arniko-claim-engine-'));
      writeFileSync(
        join(tree, 'notes.py'),
        [
          'from flask import Flask, request',
          'import os',
          '',
          'app = Flask(__name__)',
          '',
          '',
          '@app.route("/notes")',
          'def read_note():',
          '    name = request.args.get("name")',
          '    with open(os.path.join("/srv/notes", name)) as handle:',
          '        return handle.read()',
          '',
        ].join('\n')
      );

      const both = await new OpenGrepScanner().run({ type: 'codebase', identifier: tree });
      const one = await new OpenGrepScanner({ rules: [DEFAULT_RULE_SOURCES[0]] }).run({
        type: 'codebase',
        identifier: tree,
      });

      expect(both.status).toBe('completed');
      expect(one.status).toBe('completed');
      // The traversal is in the tree, and the shipped configuration reports it
      // exactly as often as a single pack does.
      expect(one.findings.length).toBeGreaterThan(0);
      expect(both.findings).toHaveLength(one.findings.length);
      expect(both.findings.every((finding) => existsSync(finding.location?.file ?? ''))).toBe(true);
    },
    120_000
  );
});
