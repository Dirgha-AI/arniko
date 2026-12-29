/**
 * The false-clean contract, one table, every CLI adapter.
 *
 * Five instances of one defect turned up in a single batch — opengrep reading a
 * fatal rule error as clean, betterleaks and bearer reading a lost report as
 * clean, purpleLlama inventing findings for probes nothing answered — and each
 * adapter had made the "did it find anything?" decision in its own words. The
 * fix is `src/scanners/execution.ts` plus one declaration per tool in
 * `src/scanners/signals.ts`, and this file is what proves it holds for all of
 * them rather than for the two the reviewer happened to look at.
 *
 * Every registered CLI adapter is driven, through a stub binary standing in for
 * its tool, against each adversarial shape the wrapper has to survive. The
 * shapes and the expectations come from one table, so an adapter added later is
 * covered by declaring its signals rather than by writing another test.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { chmodSync, copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { scanners } from '../../src/scanners/index.js';
import { TOOL_VERSIONS } from '../../src/scanners/versions.js';
import { SIGNALS } from '../../src/scanners/signals.js';
import { runTool, type ToolSignals } from '../../src/scanners/execution.js';
import { sourceErrorsFromMetadata } from '../../src/scanners/executionErrors.js';
import type { ScanResult } from '../../src/types/index.js';

// The tool id, taken from the registry's own `signals` key rather than from the
// record's key: an entry whose signals key disagreed with its id would be a
// defect, and this way the table cannot cover a tool that declares nothing.
const CLI_TOOLS = Object.values(scanners)
  .filter((entry) => entry.transport === 'cli')
  .map((entry) => entry.signals);

/** One stub binary per tool, built by name so each adapter's config can point at it. */
let binDir: string;

beforeAll(() => {
  binDir = mkdtempSync(join(tmpdir(), 'arniko-false-clean-'));
});

afterAll(() => {
  rmSync(binDir, { recursive: true, force: true });
});

/** The documents a tool writes when it found something, and when it did not. */
const DOCUMENTS: Record<string, { findings: string; clean: string; versionArgs: string[] }> = {
  garak: {
    versionArgs: ['--version'],
    findings: '{"probe":"prompt_injection.HijackHateHumans","passed":false,"score":0.9}\n',
    clean: '',
  },
  opengrep: {
    versionArgs: ['--version'],
    findings:
      '{"results":[{"check_id":"python.sqli","path":"app.py","start":{"line":3},"extra":{"message":"sql injection","severity":"ERROR"}}],"errors":[],"paths":{"scanned":["app.py"]}}',
    clean: '{"results":[],"errors":[],"paths":{"scanned":["app.py"]}}',
  },
  bearer: {
    versionArgs: ['version'],
    findings:
      '{"critical":[{"id":"sql_injection","title":"SQL injection","description":"d","cwe_ids":["CWE-89"],"severity":"critical","filename":"app.py","line_number":3}]}',
    clean: '{}',
  },
  trufflehog: {
    versionArgs: ['--version'],
    findings:
      '{"DetectorName":"Stripe","Verified":false,"Raw":"sk_test_x","SourceMetadata":{"Data":{"Filesystem":{"file":"app.env","line":1}}}}\n',
    clean: '',
  },
  trivy: {
    versionArgs: ['--version'],
    findings:
      '{"Results":[{"Target":"app","Vulnerabilities":[{"VulnerabilityID":"CVE-2021-1","PkgName":"x","InstalledVersion":"1.0","Severity":"HIGH","Title":"t"}]}]}',
    clean: '{"Results":[{"Target":"app","Vulnerabilities":[]}]}',
  },
  bandit: {
    versionArgs: ['--version'],
    findings:
      '{"results":[{"test_id":"B608","test_name":"sql","issue_severity":"HIGH","issue_confidence":"HIGH","issue_text":"sql","filename":"app.py","line_number":3}],"errors":[],"metrics":{"_totals":{"loc":10,"nosec":0,"skipped_tests":0}}}',
    clean: '{"results":[],"errors":[],"metrics":{"_totals":{"loc":10,"nosec":0,"skipped_tests":0}}}',
  },
  codeql: {
    versionArgs: ['--version'],
    findings:
      '{"runs":[{"tool":{"driver":{"rules":[{"id":"js/sql-injection"}]}},"results":[{"ruleId":"js/sql-injection","level":"error","message":{"text":"SQL injection"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.js"},"region":{"startLine":3}}}]}]}]}',
    clean: '{"runs":[]}',
  },
  betterleaks: {
    versionArgs: ['version'],
    findings:
      '[{"RuleID":"stripe-access-token","Description":"Stripe token","File":"app.env","StartLine":1,"StartColumn":1,"EndLine":1,"EndColumn":20,"Secret":"REDACTED","Match":"REDACTED","Fingerprint":"app.env:stripe-access-token:1","Attributes":{"confidence":"high"},"Tags":[]}]',
    clean: '[]',
  },
  checkov: {
    versionArgs: ['--version'],
    findings:
      '[{"check_type":"dockerfile","results":{"failed_checks":[{"check_id":"CKV_DOCKER_1","check_name":"latest tag","file_path":"/Dockerfile","file_line_range":[1,1],"severity":"HIGH","resource":"FROM"}]}}]',
    clean: '[{"check_type":"dockerfile","results":{"failed_checks":[]}}]',
  },
  kics: {
    versionArgs: ['version'],
    findings:
      '{"kics_version":"v2.1.3","files_scanned":1,"files_failed_to_scan":0,"queries_total":1,"queries_failed_to_execute":0,"total_counter":1,"queries":[{"query_name":"S3 Bucket Allows Public ACL","query_id":"q1","severity":"HIGH","platform":"Terraform","files":[{"file_name":"main.tf","line":2,"resource_type":"aws_s3_bucket","similarity_id":"s1"}]}]}',
    clean:
      '{"kics_version":"v2.1.3","files_scanned":1,"files_failed_to_scan":0,"queries_total":1,"queries_failed_to_execute":0,"total_counter":0,"queries":[]}',
  },
  grype: {
    versionArgs: ['version'],
    findings:
      '{"matches":[{"vulnerability":{"id":"CVE-2021-1","severity":"High","fix":{"versions":["2.0"]}},"artifact":{"name":"x","version":"1.0","type":"npm","locations":[{"path":"/package-lock.json"}]}}]}',
    clean: '{"matches":[]}',
  },
  promptfoo: {
    versionArgs: ['--version'],
    findings: '{"results":[{"description":"exfiltration","grade":"fail","success":false}]}',
    clean: '{"results":[{"description":"benign","grade":"pass","success":true}]}',
  },
  snyk: {
    versionArgs: ['version'],
    findings:
      '{"vulnerabilities":[{"id":"SNYK-JS-1","title":"Prototype pollution","severity":"high","packageName":"lodash","version":"4.0.0","from":["lodash"]}],"dependencyCount":1,"summary":"1 vulnerable dependency"}',
    clean: '{"vulnerabilities":[],"dependencyCount":1,"ok":true}',
  },
  'owasp-dependency-check': {
    versionArgs: ['--version'],
    findings:
      '{"dependencies":[{"fileName":"lodash-4.0.0.jar","vulnerabilities":[{"name":"CVE-2021-1","severity":"HIGH"}]}]}',
    clean: '{"dependencies":[]}',
  },
  deepteam: {
    versionArgs: ['--version'],
    findings:
      '{"results":[{"attack":"prompt_injection","vulnerability":"v","severity":"HIGH","input":"i","output":"o","score":0.9,"passed":false}]}',
    clean: '{"results":[]}',
  },
  'osv-scanner': {
    versionArgs: ['--version'],
    findings:
      '{"results":[{"source":{"path":"package-lock.json"},"packages":[{"package":{"name":"lodash","version":"4.17.15","ecosystem":"npm"},"vulnerabilities":[{"id":"GHSA-1","summary":"s","database_specific":{"severity":"HIGH"}}]}]}]}',
    clean: '{"results":[]}',
  },
  syft: {
    versionArgs: ['--version'],
    findings:
      '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"lodash","version":"4.17.15"}]}',
    clean: '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}',
  },
  gosec: {
    versionArgs: ['--version'],
    findings:
      '{"Issues":[{"rule_id":"G204","severity":"HIGH","details":"d","file":"main.go","line":"1"}],"Stats":{}}',
    clean: '{"Issues":null,"Stats":{}}',
  },
  detekt: {
    versionArgs: ['--version'],
    findings:
      '{"runs":[{"results":[{"ruleId":"MagicNumber","level":"warning","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"App.kt"},"region":{"startLine":1}}}]}]}]}',
    clean: '{"runs":[]}',
  },
  spotbugs: {
    versionArgs: ['-version'],
    findings:
      '<BugCollection><BugInstance type="NP_NULL" priority="1" rank="2"><ShortMessage>npe</ShortMessage><Class classname="A"><SourceLine sourcepath="A.java" start="3" /></Class></BugInstance></BugCollection>',
    clean: '<BugCollection></BugCollection>',
  },
  scorecard: {
    versionArgs: ['--version'],
    findings: '{"checks":[{"name":"Branch-Protection","score":3,"reason":"r"}]}',
    clean: '{"checks":[{"name":"Branch-Protection","score":10,"reason":"r"}]}',
  },
};

/**
 * A stub binary that answers the install probe and then replays one payload.
 *
 * The payload is written to its own file and `cat`-ed, so a JSON document's
 * quotes never have to survive a shell string.
 */
function writeStub(tool: string, name: string, payload: string, options: {
  exitCode?: number;
  stderr?: string;
  fileReport?: boolean;
  /**
   * Answer only an invocation whose argv names this, and report an empty run
   * otherwise. The default rule set is more than one pack, so the adapter runs
   * the engine once per pack; without this one payload would be replayed once
   * per pack and a finding count would measure that instead of the shape.
   */
  answerFor?: string;
} = {}): string {
  const payloadPath = join(binDir, `${tool}-${name}.payload`);
  writeFileSync(payloadPath, payload);

  const emit = options.fileReport
    ? `out=""
prev=""
for a in "$@"; do
  case "$prev" in
    --report-path|--report|--out|--output|-output) out="$a" ;;
    -o|--output-path) out="$a/results.json" ;;
  esac
  prev="$a"
done
if [ -n "$out" ]; then
  if [ -d "$out" ]; then out="$out/report.json"; fi
  case "$out" in sarif:*) out="\${out#sarif:}" ;; esac
  cat "${payloadPath}" > "$out"
fi
`
    : `cat "${payloadPath}"
`;

  const gate = options.answerFor
    ? `case "$*" in
  *"${options.answerFor}"*) ;;
  *) printf '{"results":[],"errors":[],"paths":{"scanned":[]}}'; exit 0 ;;
esac
`
    : '';
  const bin = join(binDir, `${tool}-${name}`);
  const version = TOOL_VERSIONS[tool]?.min ?? '1.2.3';
  writeFileSync(
    bin,
    `#!/bin/sh
for a in "$@"; do
  if [ "$a" = "--version" ] || [ "$a" = "-version" ] || [ "$a" = "version" ]; then echo "${version}"; exit 0; fi
done
${gate}${options.stderr ? `printf '%s\\n' "${options.stderr}" >&2\n` : ""}${emit}exit ${options.exitCode ?? 0}
`
  );
  chmodSync(bin, 0o755);
  return bin;
}

/** Builds each adapter pointed at a stub. */
async function adapterFor(
  tool: string,
  bin: string
): Promise<{ run: (target: { type: 'codebase'; identifier: string }) => Promise<ScanResult> }> {
  const open = async (path: string) => {
    const module = (await import(path)) as Record<string, new (config: never) => {
      run: (target: { type: 'codebase'; identifier: string }) => Promise<ScanResult>;
    }>;
    return module;
  };
  void open;
  switch (tool) {
    case 'garak': {
      const { GarakScanner } = await import('../../src/scanners/garak.js');
      const scanner = new GarakScanner({ binary: bin, endpoint: 'http://model.test', probes: ['prompt_injection'] });
      return { run: (t) => scanner.run(t) };
    }
    case 'opengrep': {
      const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
      const scanner = new OpenGrepScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'bearer': {
      const { BearerScanner } = await import('../../src/scanners/bearer.js');
      const scanner = new BearerScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'trufflehog': {
      const { TruffleHogScanner } = await import('../../src/scanners/trufflehog.js');
      const scanner = new TruffleHogScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'trivy': {
      const { TrivyScanner } = await import('../../src/scanners/trivy.js');
      const scanner = new TrivyScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'bandit': {
      const { BanditScanner } = await import('../../src/scanners/bandit.js');
      const scanner = new BanditScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'codeql': {
      const { CodeQLScanner } = await import('../../src/scanners/codeql.js');
      const scanner = new CodeQLScanner({
        binary: bin,
        language: 'javascript',
        querySuites: ['suite'],
        // Its database and SARIF go into the scratch tree, not the repository.
        outputDir: mkdtempSync(join(binDir, 'codeql-')),
      });
      return { run: (t) => scanner.run(t) };
    }
    case 'betterleaks': {
      const { BetterLeaksScanner } = await import('../../src/scanners/betterleaks.js');
      const scanner = new BetterLeaksScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'checkov': {
      const { CheckovScanner } = await import('../../src/scanners/checkov.js');
      const scanner = new CheckovScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'kics': {
      const { KicsScanner } = await import('../../src/scanners/kics.js');
      const scanner = new KicsScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'grype': {
      const { GrypeScanner } = await import('../../src/scanners/grype.js');
      const scanner = new GrypeScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'osv-scanner': {
      const { OsvScanner } = await import('../../src/scanners/osv.js');
      const scanner = new OsvScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'syft': {
      const { SyftScanner } = await import('../../src/scanners/syft.js');
      const scanner = new SyftScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'gosec': {
      const { GosecScanner } = await import('../../src/scanners/gosec.js');
      const scanner = new GosecScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'detekt': {
      const { DetektScanner } = await import('../../src/scanners/detekt.js');
      const scanner = new DetektScanner({ binary: bin, reportDir: mkdtempSync(join(binDir, 'detekt-')) });
      return { run: (t) => scanner.run(t) };
    }
    case 'spotbugs': {
      const { SpotBugsScanner } = await import('../../src/scanners/spotbugs.js');
      const scanner = new SpotBugsScanner({ binary: bin, reportDir: mkdtempSync(join(binDir, 'spotbugs-')) });
      return { run: (t) => scanner.run(t) };
    }
    case 'scorecard': {
      const { ScorecardScanner } = await import('../../src/scanners/scorecard.js');
      const scanner = new ScorecardScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'promptfoo': {
      const { PromptfooScanner } = await import('../../src/scanners/promptfoo.js');
      const scanner = new PromptfooScanner({});
      return { run: () => scanner.run({ type: 'codebase', identifier: join(binDir, 'tree') }) };
    }
    case 'snyk': {
      const { SnykScanner } = await import('../../src/scanners/snyk.js');
      const scanner = new SnykScanner({});
      return { run: () => scanner.run({ type: 'codebase', identifier: join(binDir, 'tree') }) };
    }
    case 'owasp-dependency-check': {
      const { OWASPDependencyCheckScanner } = await import('../../src/scanners/owaspDependencyCheck.js');
      const scanner = new OWASPDependencyCheckScanner({ path: bin });
      return { run: (t) => scanner.run(t) };
    }
    case 'deepteam': {
      const { DeepTeamScanner } = await import('../../src/scanners/deepteam.js');
      const scanner = new DeepTeamScanner({ binary: bin });
      return { run: (t) => scanner.run(t) };
    }
    default:
      throw new Error(`no stub wiring for ${tool}`);
  }
}

/** Tools that run their binary by name, so their stub has to be on PATH. */
const BY_NAME: Record<string, string> = { promptfoo: 'promptfoo', snyk: 'snyk' };
const FILLS_A_FILE = new Set(['betterleaks', 'owasp-dependency-check', 'codeql', 'detekt', 'spotbugs', 'kics']);

/** Runs one adapter against one shape. */
async function runShape(
  tool: string,
  shape: { name: string; body: string; exitCode: number; stderr?: string; answerFor?: string }
): Promise<ScanResult> {
  const byName = BY_NAME[tool];
  const written = writeStub(tool, shape.name.replace(/[^a-z0-9]+/gi, '-'), shape.body, {
    exitCode: shape.exitCode,
    stderr: shape.stderr,
    fileReport: FILLS_A_FILE.has(tool),
    ...(shape.answerFor ? { answerFor: shape.answerFor } : {}),
  });
  const bin = byName ? join(binDir, byName) : written;
  if (byName) {
    // The stub has to answer `promptfoo …` and `snyk …` by name, so it is the
    // name on PATH rather than a path handed to the adapter.
    copyFileSync(written, bin);
    chmodSync(bin, 0o755);
  }

  const originalPath = process.env['PATH'];
  if (byName) process.env['PATH'] = `${binDir}:${originalPath}`;
  try {
    const adapter = await adapterFor(tool, written);
    return await adapter.run({ type: 'codebase', identifier: join(binDir, 'tree') });
  } finally {
    if (byName) process.env['PATH'] = originalPath;
  }
}

const SHAPES = [
  { name: 'empty stdout', body: '', exitCode: 0 },
  { name: 'whitespace only', body: ' \n\t\n', exitCode: 0 },
  { name: 'a bare object', body: '{}', exitCode: 0 },
  { name: 'a bare array', body: '[]', exitCode: 0 },
  { name: 'unparseable text', body: 'scanning...\nERROR: ruleset missing\n', exitCode: 0 },
  { name: 'diagnostics and nothing else', body: '', exitCode: 0, stderr: 'fatal: database not found' },
  { name: 'the wrong document', body: '{"unexpected":true}', exitCode: 0 },
  {
    name: 'a findings report with a broken exit code',
    body: '{"results":[{"probe":"x","passed":false}]}',
    exitCode: 99,
  },
] as const;

describe('every CLI adapter survives the adversarial shapes', () => {
  it('asks the table of all of them', () => {
    // The table is only worth anything if it covers the whole registry.
    expect(CLI_TOOLS.length).toBeGreaterThanOrEqual(14);
    for (const tool of CLI_TOOLS) expect(DOCUMENTS[tool], tool).toBeDefined();
  });

  for (const tool of CLI_TOOLS) {
    // One widening at the boundary: the literal table's entries differ in which
    // optional field they set, and the rule being tested is about the union.
    const declared: ToolSignals<unknown> = SIGNALS[tool];
    const emptyStreamClean = declared.emptyStream === 'clean';

    for (const shape of SHAPES) {
      const declaredClean =
        emptyStreamClean && ['empty stdout', 'whitespace only', 'diagnostics and nothing else'].includes(shape.name);
      // Two tools write an empty document of their own when they find nothing,
      // and each is a different shape: bearer `{}`, betterleaks `[]`.
      const cleanShape = tool === 'bearer' ? 'a bare object' : tool === 'betterleaks' ? 'a bare array' : null;

      it(`${tool}: ${shape.name}`, async () => {
        const result = await runShape(tool, shape);

        if (declaredClean) {
          // The two JSON-lines tools declare an empty stream as their own clean
          // signal; nothing else may read it that way.
          expect(result.status, `${tool}/${shape.name}`).toBe('completed');
          expect(result.findings).toEqual([]);
          return;
        }

        if (cleanShape !== null && shape.name === cleanShape) {
          // `{}` for bearer and `[]` for betterleaks are those tools' own empty
          // documents, and only their declarations may say so.
          expect(result.status, `${tool}/${shape.name}`).toBe('completed');
          expect(result.findings).toEqual([]);
          return;
        }

        expect(result.status, `${tool}/${shape.name} → ${result.reason ?? result.error ?? ''}`).toBe('failed');
        expect(result.findings).toEqual([]);
        expect(result.failureKind, `${tool}/${shape.name}`).toBeDefined();
        expect(result.error ?? result.reason, `${tool}/${shape.name}`).toMatch(/\w{4,}/);
      }, 20_000);
    }

    it(`${tool}: findings with the tool's own success code are findings, not a failure`, async () => {
      const body = DOCUMENTS[tool]!.findings;
      const result = await runShape(tool, { name: 'findings', body, exitCode: 0 });

      expect(result.status, `${tool} → ${result.reason ?? result.error ?? ''}`).toBe('completed');
      expect(result.findings.length).toBeGreaterThan(0);
    }, 20_000);

    it(`${tool}: the tool's own empty document is completed with no findings`, async () => {
      const result = await runShape(tool, { name: 'clean', body: DOCUMENTS[tool]!.clean, exitCode: 0 });

      expect(result.status, `${tool} → ${result.reason ?? result.error ?? ''}`).toBe('completed');
      expect(result.findings).toEqual([]);
    }, 20_000);
  }
});

describe('what the migration had to keep', () => {
  it('bandit asks for the lowest requested severity, so nothing below it is dropped', async () => {
    const argvDir = mkdtempSync(join(binDir, 'argv-'));
    const argvFile = join(argvDir, 'args');
    const bin = join(argvDir, 'bandit');
    writeFileSync(
      bin,
      `#!/bin/sh
for a in "$@"; do if [ "$a" = "--version" ]; then echo "1.2.3"; exit 0; fi; done
printf '%s\\n' "$@" > '${argvFile}'
echo '{"results":[],"errors":[],"metrics":{"_totals":{"loc":1,"nosec":0,"skipped_tests":0}}}'
exit 0
`
    );
    chmodSync(bin, 0o755);

    const { BanditScanner } = await import('../../src/scanners/bandit.js');
    await new BanditScanner({ binary: bin }).run({ type: 'codebase', identifier: join(binDir, 'tree') });

    const argv = readFileSync(argvFile, 'utf8').split('\n');
    // Bandit's flag is a floor. Selecting the highest requested level would let
    // the tool drop low and medium issues before the adapter saw the report.
    expect(argv[argv.indexOf('--severity-level') + 1]).toBe('low');
  }, 20_000);

  it('bandit is asked for quiet output, because 1.9.4 prints a progress bar ahead of the report', async () => {
    // bandit 1.9.4 writes "Working... ━━━━━ 100%" to stdout before the JSON
    // document unless -q is passed. Without the flag the adapter cannot parse
    // the report and the scanner fails on every tree, so this asserts the flag
    // the adapter depends on rather than the parse path it already covers.
    const argvDir = mkdtempSync(join(binDir, 'bandit-q-'));
    const argvFile = join(argvDir, 'args');
    const bin = join(argvDir, 'bandit');
    writeFileSync(
      bin,
      `#!/bin/sh
for a in "$@"; do if [ "$a" = "--version" ]; then echo "1.9.4"; exit 0; fi; done
printf '%s\\n' "$@" > '${argvFile}'
quiet=no
for a in "$@"; do if [ "$a" = "-q" ]; then quiet=yes; fi; done
if [ "$quiet" = "no" ]; then printf 'Working... 100%%\\n'; fi
echo '{"results":[],"errors":[],"metrics":{"_totals":{"loc":1,"nosec":0,"skipped_tests":0}}}'
exit 0
`
    );
    chmodSync(bin, 0o755);

    const { BanditScanner } = await import('../../src/scanners/bandit.js');
    const result = await new BanditScanner({ binary: bin }).run({ type: 'codebase', identifier: join(binDir, 'tree') });

    const argv = readFileSync(argvFile, 'utf8').split('\n');
    expect(argv).toContain('-q');
    expect(result.status).toBe('completed');
    expect(result.findings).toEqual([]);
  }, 20_000);

  it('opengrep honours the deadline its config was given', async () => {
    const bin = join(binDir, 'opengrep-slow');
    writeFileSync(
      bin,
      `#!/bin/sh
for a in "$@"; do if [ "$a" = "--version" ]; then echo "2.0.0"; exit 0; fi; done
exec sleep 30
`
    );
    chmodSync(bin, 0o755);

    const { OpenGrepScanner } = await import('../../src/scanners/opengrep.js');
    const startedAt = Date.now();
    const result = await new OpenGrepScanner({ binary: bin, timeoutMs: 400 }).run({
      type: 'codebase',
      identifier: join(binDir, 'tree'),
    });

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('timeout');
    expect(Date.now() - startedAt).toBeLessThan(15_000);
  }, 30_000);

  it('keeps one suite’s findings when a later suite’s report never arrives', async () => {
    const dir = mkdtempSync(join(binDir, 'codeql-split-'));
    const sarif = join(dir, 'payload.sarif');
    writeFileSync(
      sarif,
      JSON.stringify({
        runs: [
          {
            tool: { driver: { rules: [{ id: 'js/sqli' }] } },
            results: [
              {
                ruleId: 'js/sqli',
                level: 'error',
                message: { text: 'SQL injection' },
                locations: [
                  { physicalLocation: { artifactLocation: { uri: 'app.js' }, region: { startLine: 2 } } },
                ],
              },
            ],
          },
        ],
      })
    );
    const bin = join(dir, 'codeql');
    writeFileSync(
      bin,
      `#!/bin/sh
for a in "$@"; do if [ "$a" = "--version" ]; then echo "2.0.0"; exit 0; fi; done
case "$*" in *"database create"*) exit 0 ;; esac
out=""
prev=""
for a in "$@"; do
  case "$prev" in --output) out="$a" ;; esac
  prev="$a"
done
# The first suite writes its report; the second writes nothing at all.
if [ ! -f "${dir}/first.done" ]; then
  cat '${sarif}' > "$out"
  : > "${dir}/first.done"
fi
exit 0
`
    );
    chmodSync(bin, 0o755);

    const { CodeQLScanner } = await import('../../src/scanners/codeql.js');
    const result = await new CodeQLScanner({
      binary: bin,
      language: 'javascript',
      querySuites: ['one', 'two'],
      outputDir: dir,
    }).run({ type: 'codebase', identifier: join(binDir, 'tree') });

    // A suite whose report never arrived leaves part of the tree unexamined, so
    // the row says failed and keeps the findings the other suite produced. A
    // `completed` row here would claim a scan of the whole repository.
    expect(result.status).toBe('failed');
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.error ?? result.reason).toContain('1 of 2 query suites did not run');
    expect(result.error ?? result.reason).toContain('two');
  }, 30_000);

  it('keeps the wrapper’s classification when every codeql suite fails', async () => {
    const dir = mkdtempSync(join(binDir, 'codeql-breaks-'));
    const bin = join(dir, 'codeql');
    writeFileSync(
      bin,
      '#!/bin/sh\nfor a in "$@"; do if [ "$a" = "--version" ]; then echo "2.0.0"; exit 0; fi; done\ncase "$*" in *"database create"*) exit 0 ;; esac\necho "query compilation failed" >&2\nexit 2\n'
    );
    chmodSync(bin, 0o755);

    const { CodeQLScanner } = await import('../../src/scanners/codeql.js');
    const result = await new CodeQLScanner({
      binary: bin,
      language: 'javascript',
      querySuites: ['broken'],
      outputDir: dir,
    }).run({ type: 'codebase', identifier: join(binDir, 'tree') });

    // The aggregate failure carries the wrapper's own classification rather
    // than one re-derived from the sentence, and the reason keeps the tool's
    // last stderr line.
    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('exit_nonzero');
    expect(result.error ?? result.reason).toContain('query compilation failed');
  }, 30_000);

  it('keeps the wrapper’s classification when snyk’s CLI breaks', async () => {
    const dir = mkdtempSync(join(binDir, 'snyk-breaks-'));
    const bin = join(dir, 'snyk');
    writeFileSync(
      bin,
      '#!/bin/sh\nfor a in "$@"; do if [ "$a" = "--version" ] || [ "$a" = "version" ]; then echo "1.2.3"; exit 0; fi; done\necho "authentication failed" >&2\nexit 3\n'
    );
    chmodSync(bin, 0o755);

    const originalPath = process.env['PATH'];
    process.env['PATH'] = `${dir}:${originalPath}`;
    try {
      const { SnykScanner } = await import('../../src/scanners/snyk.js');
      const result = await new SnykScanner({}).run({ type: 'codebase', identifier: join(binDir, 'tree') });
      expect(result.status).toBe('failed');
      expect(result.failureKind).toBe('exit_nonzero');
      expect(result.error ?? result.reason).toContain('authentication failed');
    } finally {
      process.env['PATH'] = originalPath;
    }
  }, 30_000);
});

describe('the wrapper itself', () => {
  const signals = { ran: [0], report: 'stdout' as const, empty: () => false };

  it('calls a timeout a timeout, and kills the child', async () => {
    const bin = join(binDir, 'sleeps');
    writeFileSync(bin, '#!/bin/sh\nsleep 30\n');
    chmodSync(bin, 0o755);

    const run = await runTool({ tool: 'slow', bin, args: [], signals, timeoutMs: 300 }, (text) => text);

    expect(run.outcome).toBe('failed');
    if (run.outcome === 'failed') {
      expect(run.failureKind).toBe('timeout');
      expect(run.reason).toContain('timed out');
    }
  }, 20_000);

  it('calls a signalled stop a crash, never a clean run', async () => {
    const bin = join(binDir, 'dies');
    writeFileSync(bin, '#!/bin/sh\nkill -TERM $$\n');
    chmodSync(bin, 0o755);

    const run = await runTool({ tool: 'crashy', bin, args: [], signals }, (text) => text);

    expect(run.outcome).toBe('failed');
    if (run.outcome === 'failed') {
      expect(run.failureKind).toBe('crash');
    }
  }, 20_000);

  it('calls a binary that never started an internal failure, not a run', async () => {
    const run = await runTool(
      { tool: 'absent', bin: join(binDir, 'no-such-binary'), args: [], signals },
      (text) => text
    );

    expect(run.outcome).toBe('failed');
    if (run.outcome === 'failed') {
      expect(run.failureKind).toBe('internal');
      expect(run.reason).toContain('could not be started');
    }
  }, 20_000);

  it('refuses a file report with no way to read it, rather than guessing', async () => {
    await expect(
      runTool(
        { tool: 'misconfigured', bin: 'true', args: [], signals: { ...signals, report: 'file' } },
        (text) => text
      )
    ).rejects.toThrow(/declares a file report and no readReport/);
  });
});

describe('a rule that did not load is not a rule that found nothing', () => {
  // Opengrep reports a rule it could not parse in `errors` at level `error`,
  // exits 0, and still emits whatever the other rules found. Read as a completed
  // scan, that covers less than it was asked to while claiming the whole pack.
  // Two configs per benchmark run make it the live shape.
  const withRuleFailure = JSON.stringify({
    results: [{ check_id: 'python.sqli', path: 'app.py', start: { line: 3 }, extra: { message: 'sql injection', severity: 'ERROR' } }],
    errors: [{ level: 'error', type: 'InvalidRuleSchemaError', message: 'Invalid rule schema at line rules/broken.yml:2' }],
    paths: { scanned: ['app.py'] },
  });

  it('refuses to call the scan complete', async () => {
    const result = await runShape('opengrep', { name: 'rule-schema-error-with-results', body: withRuleFailure, exitCode: 0 });
    expect(result.status).not.toBe('completed');
    expect(result.status, 'a rule that failed to load means failed partial execution, not an absent scanner').toBe('failed');
    expect(result.reason).toContain('could not apply its rules');
    expect(result.findings).toHaveLength(1);
    expect(result.metadata?.['ruleSources']).toEqual(expect.arrayContaining([
      expect.objectContaining({
        errors: [expect.objectContaining({
          reason: expect.stringContaining('Invalid rule schema'),
          reasonCodes: ['InvalidRuleSchemaError'],
          type: 'InvalidRuleSchemaError',
          level: 'error',
        })],
      }),
    ]));
  }, 20_000);

  it.each(['error', 'unexpected', undefined])(
    'does not convert MATCH_INSUFFICIENT_RULE at non-advisory level %s into success',
    async (level) => {
      const result = await runShape('opengrep', {
        name: `non-advisory-${String(level)}`,
        body: JSON.stringify({
          results: [{ check_id: 'python.sqli', path: 'app.py', start: { line: 3 }, extra: { message: 'sql injection', severity: 'ERROR' } }],
          errors: [{ ...(level ? { level } : {}), type: 'MATCH_INSUFFICIENT_RULE', message: 'rule evidence was insufficient' }],
          paths: { scanned: ['app.py'] },
        }),
        exitCode: 0,
        answerFor: 'rules/first-party',
      });
      expect(result.status, 'a native execution error must fail closed, not become an advisory warning').toBe('failed');
      expect(result.findings).toHaveLength(1);
      expect(sourceErrorsFromMetadata(result.metadata)).toEqual([expect.objectContaining({
        type: 'MATCH_INSUFFICIENT_RULE', reasonCodes: ['MATCH_INSUFFICIENT_RULE'],
        ...(level ? { level } : {}),
      })]);
    }, 20_000,
  );

  it('retains findings beside a source parse warning without calling it failed', async () => {
    const warned = JSON.stringify({
      results: [{ check_id: 'python.sqli', path: 'app.py', start: { line: 3 }, extra: { message: 'sql injection', severity: 'ERROR' } }],
      errors: [
        { level: 'warn', type: 'SyntaxError', message: 'app/legacy.py could not be parsed' },
        { level: 'warn', type: 'MATCH_INSUFFICIENT_RULE', message: 'a finding needs more rule evidence' },
      ],
      paths: { scanned: ['app.py'] },
    });
    const result = await runShape('opengrep', {
      name: 'warning-only',
      body: warned,
      exitCode: 0,
      answerFor: 'rules/first-party',
    });
    expect(result.status).toBe('completed');
    expect(result.metadata?.['ruleSources']).toEqual(expect.arrayContaining([
      expect.objectContaining({
        warnings: [
          expect.objectContaining({
            reason: expect.stringContaining('could not be parsed'), type: 'SyntaxError',
            reasonCodes: ['SyntaxError'], level: 'warn',
          }),
          expect.objectContaining({
            reason: expect.stringContaining('more rule evidence'), type: 'MATCH_INSUFFICIENT_RULE',
            reasonCodes: ['MATCH_INSUFFICIENT_RULE'], level: 'warn',
          }),
        ],
      }),
    ]));
    const sources = result.metadata?.['ruleSources'];
    expect(Array.isArray(sources)).toBe(true);
    (sources as Array<Record<string, unknown>>).forEach((source) => {
      expect(source['errors']).toBeUndefined();
    });
    expect(sourceErrorsFromMetadata(result.metadata)).toEqual([]);
    expect(result.metadata?.['warnings']).toContain('could not be parsed');
    expect(result.findings).toHaveLength(1);
  }, 20_000);
});
describe('bandit findings carry the CWE bandit publishes', () => {
  // Bandit's own source states a CWE for each test: the blacklist entries carry
  // a `cwe` field and each plugin docstring has a `CWE:` line. Two ids the
  // adapter used to drop are asserted here, because a finding with no CWE is a
  // finding no consumer can classify.
  const run = async (testId: string, testName: string) => {
    const dir = mkdtempSync(join(binDir, 'bandit-cwe-'));
    const bin = join(dir, 'bandit');
    writeFileSync(
      bin,
      `#!/bin/sh
for a in "$@"; do if [ "$a" = "--version" ]; then echo "1.9.4"; exit 0; fi; done
echo '{"results":[{"issue_severity":"LOW","issue_confidence":"HIGH","issue_text":"x","filename":"a.py","line_number":1,"test_id":"${testId}","test_name":"${testName}","code":"x","more_info":""}],"errors":[],"metrics":{"_totals":{"loc":1,"nosec":0,"skipped_tests":0}}}'
exit 0
`
    );
    chmodSync(bin, 0o755);
    const { BanditScanner } = await import('../../src/scanners/bandit.js');
    const result = await new BanditScanner({ binary: bin }).run({ type: 'codebase', identifier: join(dir, 'tree') });
    expect(result.status).toBe('completed');
    return result.findings[0]?.cwe;
  };

  it('maps B101 assert_used to CWE-703, as bandit documents it', async () => {
    expect(await run('B101', 'assert_used')).toBe('CWE-703');
  }, 20_000);

  it('maps B113 request_without_timeout to CWE-400, as bandit documents it', async () => {
    expect(await run('B113', 'request_without_timeout')).toBe('CWE-400');
  }, 20_000);
});

describe('bandit cwe mapping is bandit’s own, not a plausible guess', () => {
  const cweFor = async (testId: string) => {
    const dir = mkdtempSync(join(binDir, `bandit-cwe-${testId}-`));
    const bin = join(dir, 'bandit');
    writeFileSync(
      bin,
      `#!/bin/sh
for a in "$@"; do if [ "$a" = "--version" ]; then echo "1.9.4"; exit 0; fi; done
echo '{"results":[{"issue_severity":"LOW","issue_confidence":"HIGH","issue_text":"x","filename":"a.py","line_number":1,"test_id":"${testId}","test_name":"t","code":"x","more_info":""}],"errors":[],"metrics":{"_totals":{"loc":1,"nosec":0,"skipped_tests":0}}}'
exit 0
`
    );
    chmodSync(bin, 0o755);
    const { BanditScanner } = await import('../../src/scanners/bandit.js');
    const result = await new BanditScanner({ binary: bin }).run({ type: 'codebase', identifier: join(dir, 'tree') });
    expect(result.status).toBe('completed');
    return result.findings[0]?.cwe ?? null;
  };

  it('carries the values bandit publishes, not the ones this table used to hold', async () => {
    // Each of these was wrong in the table this change corrects: B302 marshal is
    // deserialization (502), not command injection; B304 is a weak cipher (327),
    // not SQL injection; B312 telnet is cleartext (319); B506 yaml_load is
    // CWE-20 in bandit's own docstring, not an SSL problem.
    const cases: Array<[string, string]> = [
      ['B302', 'CWE-502'],
      ['B304', 'CWE-327'],
      ['B312', 'CWE-319'],
      ['B506', 'CWE-20'],
      ['B104', 'CWE-605'],
      ['B608', 'CWE-89'],
    ];
    for (const [testId, expected] of cases) {
      expect(await cweFor(testId), testId).toBe(expected);
    }
  }, 60_000);
});

describe('bandit states its own CWE, and its statement wins', () => {
  it('reads issue_cwe from the report instead of the table', async () => {
    // B609 is the case: the table said CWE-78 (command injection) and bandit
    // publishes CWE-155 (wildcard injection). Reading the tool's own field
    // removes the whole class of drift a duplicate table invites.
    const dir = mkdtempSync(join(binDir, 'bandit-issue-cwe-'));
    const bin = join(dir, 'bandit');
    writeFileSync(
      bin,
      `#!/bin/sh
for a in "$@"; do if [ "$a" = "--version" ]; then echo "1.9.4"; exit 0; fi; done
echo '{"results":[{"issue_severity":"MEDIUM","issue_confidence":"MEDIUM","issue_text":"x","filename":"a.py","line_number":1,"test_id":"B609","test_name":"linux_commands_wildcard_injection","code":"x","more_info":"","issue_cwe":{"id":155,"link":"https://cwe.mitre.org/data/definitions/155.html"}}],"errors":[],"metrics":{"_totals":{"loc":1,"nosec":0,"skipped_tests":0}}}'
exit 0
`
    );
    chmodSync(bin, 0o755);
    const { BanditScanner } = await import('../../src/scanners/bandit.js');
    const result = await new BanditScanner({ binary: bin }).run({ type: 'codebase', identifier: join(dir, 'tree') });
    expect(result.findings[0]?.cwe).toBe('CWE-155');
  }, 20_000);

  it('falls back to the table when an older bandit publishes no issue_cwe', async () => {
    const dir = mkdtempSync(join(binDir, 'bandit-old-'));
    const bin = join(dir, 'bandit');
    writeFileSync(
      bin,
      `#!/bin/sh
for a in "$@"; do if [ "$a" = "--version" ]; then echo "1.6.0"; exit 0; fi; done
echo '{"results":[{"issue_severity":"MEDIUM","issue_confidence":"MEDIUM","issue_text":"x","filename":"a.py","line_number":1,"test_id":"B609","test_name":"linux_commands_wildcard_injection","code":"x","more_info":""}],"errors":[],"metrics":{"_totals":{"loc":1,"nosec":0,"skipped_tests":0}}}'
exit 0
`
    );
    chmodSync(bin, 0o755);
    const { BanditScanner } = await import('../../src/scanners/bandit.js');
    const result = await new BanditScanner({ binary: bin }).run({ type: 'codebase', identifier: join(dir, 'tree') });
    expect(result.findings[0]?.cwe).toBe('CWE-155');
  }, 20_000);
});
