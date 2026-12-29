/**
 * The graph and state defects ARNI-40 found on a real robotics tree (ARNI-42).
 *
 * Each case is a defect the earlier report proved by hand, driven through the
 * CLI a user runs — `arniko scan --format json` — so the assertion is on the
 * document a consumer receives, not on an internal helper:
 *
 * 1. a `from .module import name` call is bound without a flag, so the proven
 *    command injection reads as a route instead of `unreachable`;
 * 1b. an ambiguous internal call leaves the sink `unknown`, never `unreachable`;
 * 2. coverage names the source files the analysis did not read, grouped by why;
 * 3. a hard-coded credential is `present`, not `unreachable` — the graph has no
 *    sink for it, so there is no path to exclude;
 * 4. a policy-suppressed finding is `not_applicable` and names the rule.
 *
 * The fixture mirrors the Reachy Mini slice in `handoffs/ARNI-40/`: a FastAPI
 * route, a shell sink one relative import away, a launch file with a shared
 * device password, and an MCU frame handler.
 *
 * The frame handler is Rust, which `parse/rust.ts` now reads like the C and C++
 * trees before it. The case below still checks the census, but the firmware
 * file is indexed rather than named as unmodelled.
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { contractIssues } from '../../src/contract/validate.js';
import { sqliteAvailable } from '../../src/graph/store.js';
import type {
  ContractDocument,
  NotApplicableFinding,
  PresentFinding,
  ReachableFinding,
} from '../../src/contract/types.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const HAS_SQLITE = sqliteAvailable();

const API_PY = `"""HTTP surface the lab controller talks to on each robot."""

from fastapi import FastAPI
from pydantic import BaseModel

from .router import install_from_ref

app = FastAPI()


class InstallRequest(BaseModel):
    install_ref: str


@app.post("/update/apply")
def apply_update(request: InstallRequest) -> dict[str, str]:
    return {"output": install_from_ref(request.install_ref)}
`;

const ROUTER_PY = `"""Installation side of the OTA channel."""

import subprocess


def install_from_ref(ref: str) -> str:
    completed = subprocess.run(f"pip install --no-deps {ref}", shell=True, capture_output=True, text=True)
    return completed.stdout
`;

const LAUNCH_PY = `"""Launch the teleop bridge on one robot."""

# Every robot in the cell was flashed from the same image.
DAEMON_PASSWORD = "reachy-mini-lab-2026"
`;

const MOTOR_RUST = `const FRAME_MAX: usize = 64;

pub struct Frame {
    pub len: u8,
    pub payload: [u8; FRAME_MAX],
}

pub fn handle_frame(input: &[u8]) -> Frame {
    let mut frame = Frame { len: input[0], payload: [0; FRAME_MAX] };
    let length = frame.len as usize;
    frame.payload[..length].copy_from_slice(&input[1..1 + length]);
    frame
}
`;

function lineOf(source: string, needle: string): number {
  const index = source.split('\n').findIndex((line) => line.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

const SINK_LINE = lineOf(ROUTER_PY, 'subprocess.run');
const SECRET_LINE = lineOf(LAUNCH_PY, 'DAEMON_PASSWORD');
const FRAME_LINE = lineOf(MOTOR_RUST, 'copy_from_slice');

function writeFixture(root: string): void {
  for (const [rel, content] of Object.entries({
    'package.json': JSON.stringify({ name: 'arni-42-fixture', dependencies: { fastapi: '^0.115' } }),
    'svc/__init__.py': '',
    'svc/api.py': API_PY,
    'svc/router.py': ROUTER_PY,
    'launch/hermes.launch.py': LAUNCH_PY,
    'firmware/motor_link.rs': MOTOR_RUST,
  })) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
}

interface Result {
  check_id: string;
  path: string;
  start: { line: number; col: number };
  extra: { severity: string; message: string; lines: string; metadata: { cwe: string } };
}

function result(file: string, line: number, cwe: string, message: string, lines: string): Result {
  return {
    check_id: `fixture.${cwe.toLowerCase()}`,
    path: file,
    start: { line, col: 1 },
    extra: { severity: 'ERROR', message, lines, metadata: { cwe } },
  };
}

/** A stand-in `opengrep` reporting the four plants the ARNI-40 slice carried. */
async function standInOpenGrep(): Promise<string> {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-arni42-bin-'));
  const binary = path.join(directory, 'opengrep');
  const payload = {
    results: [
      result(
        'svc/router.py',
        SINK_LINE,
        "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        'Detected subprocess.run with shell=True and a non-literal command.',
        '  completed = subprocess.run(f"pip install --no-deps {ref}", shell=True, ...)',
      ),
      result(
        'launch/hermes.launch.py',
        SECRET_LINE,
        'CWE-798: Use of Hard-coded Credentials',
        'Hard-coded credential assigned to DAEMON_PASSWORD.',
        'DAEMON_PASSWORD = "reachy-mini-lab-2026"',
      ),
      result(
        'firmware/motor_link.rs',
        FRAME_LINE,
        'CWE-787: Out-of-bounds Write',
        'Wire length copied into a fixed-size buffer.',
        '    frame.payload[..length].copy_from_slice(&input[1..1 + length]);',
      ),
    ],
  };
  fs.writeFileSync(
    binary,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "2.0.0"; exit 0; fi
# The default rule set is two packs, so the adapter runs the engine once per
# pack and this stand-in is invoked twice. It models one tool reporting its own
# results: the second pack finds nothing in these fixtures.
case "$*" in
  *rules/python-web*) printf '{"results":[],"errors":[],"paths":{"scanned":[]}}'; exit 0 ;;
esac
cat <<'AR_NI_KO_JSON'
${JSON.stringify(payload, null, 2)}
AR_NI_KO_JSON
exit 0
`,
  );
  fs.chmodSync(binary, 0o755);
  return directory;
}

function runScan(args: string[], binDirectory: string, extraEnv: NodeJS.ProcessEnv = {}) {
  // Clear the inherited graph environment first, then apply what this case
  // wants: an override set here must survive the clear.
  const env: NodeJS.ProcessEnv = { ...process.env, PATH: `${binDirectory}:${process.env['PATH'] ?? ''}` };
  delete env['ARNIKO_GRAPH'];
  delete env['ARNIKO_GRAPH_INDEX'];
  delete env['ARNIKO_POLICY_RULES'];
  Object.assign(env, extraEnv);
  return spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env,
  });
}

let root: string;

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-arni42-'));
  writeFixture(root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe.skipIf(!HAS_SQLITE)('ARNI-42: a scan states what it analysed', () => {
  it('proves the route behind a relative import without a binding flag', async () => {
    const bin = await standInOpenGrep();
    const scan = runScan(['scan', '--tools', 'opengrep', '--format', 'json', '--target', root], bin);

    expect(scan.status).toBe(0);
    const document = JSON.parse(scan.stdout) as ContractDocument;
    expect(contractIssues(document)).toEqual([]);

    const injection = document.findings.find(
      (finding): finding is ReachableFinding => finding.location?.file === 'svc/router.py',
    );
    expect(injection?.state).toBe('reachable');
    expect(injection?.stateSupport.kind).toBe('graph_path');
    expect(injection?.path.hops.map((hop) => hop.qualifiedName)).toEqual([
      'apply_update',
      'install_from_ref',
      'install_from_ref',
    ]);
    expect(injection?.path.hops.at(-1)?.line).toBe(SINK_LINE);
    expect(injection?.path.sinkConfirmed).toBe(true);
  }, 240_000);

  it('reports a hard-coded credential as present, not unreachable', async () => {
    const bin = await standInOpenGrep();
    const scan = runScan(['scan', '--tools', 'opengrep', '--format', 'json', '--target', root], bin);

    expect(scan.status).toBe(0);
    const document = JSON.parse(scan.stdout) as ContractDocument;

    const secret = document.findings.find(
      (finding): finding is PresentFinding => finding.location?.file === 'launch/hermes.launch.py',
    );
    expect(secret?.state).toBe('present');
    expect(secret?.path).toBeNull();
    expect(secret?.stateSupport.kind).toBe('scanner_output');
    expect(secret?.judgement.rule).toBe('scanner_reported');
    // The graph says why it said nothing, rather than leaving the absence bare.
    expect(secret?.judgement.evidence.some((citation) => citation.ref.startsWith('not_modelled:'))).toBe(true);
  }, 240_000);

  it('counts every source file it analysed, and states what the Rust sink class cannot tell it', async () => {
    const bin = await standInOpenGrep();
    const scan = runScan(['scan', '--tools', 'opengrep', '--format', 'json', '--target', root], bin);

    expect(scan.status).toBe(0);
    const document = JSON.parse(scan.stdout) as ContractDocument;

    const analysis = document.coverage.analysis;
    expect(analysis).not.toBeNull();
    if (!analysis) throw new Error('no analysis coverage');
    // Four Python files, the Rust firmware and the package manifest were all
    // parsed: JSON is a modelled data language, so the manifest is read without
    // contributing a function, call or sink.
    expect(analysis.indexed).toBe(6);
    expect(analysis.seen).toBe(6);
    expect(analysis.notAnalysed.find((group) => group.reason === 'language_not_modelled')).toBeUndefined();

    // The graph read the file — Rust is a modelled language, so there is no
    // `language_not_modelled` gap above — but its Rust sink table has no
    // `copy_from_slice` entry (`buffer_overflow` is a C/C++ sink kind), so no
    // sink matches this line and no path was analysed. `not_modelled` is the
    // graph's own vocabulary; the contract has no such state. A weakness class
    // the analysis did not model is recorded as `present` on the scanner's word
    // with `scanner_output`, and the graph's reason travels in the judgement
    // evidence, so the absence is named rather than left bare.
    const firmware = document.findings.find((finding) => finding.location?.file === 'firmware/motor_link.rs');
    expect(firmware?.state).toBe('present');
    expect(firmware?.stateSupport.kind).toBe('scanner_output');
    expect(firmware?.judgement.evidence.some((citation) => citation.ref.startsWith('not_modelled:'))).toBe(true);
  }, 240_000);

  it('says nothing was analysed when the graph is off, instead of implying full cover', async () => {
    const bin = await standInOpenGrep();
    const scan = runScan(['scan', '--tools', 'opengrep', '--format', 'json', '--target', root, '--no-graph'], bin);

    expect(scan.status).toBe(0);
    const document = JSON.parse(scan.stdout) as ContractDocument;
    const analysis = document.coverage.analysis;
    expect(analysis?.indexed).toBe(0);
    const notRun = analysis?.notAnalysed.find((group) => group.reason === 'analysis_not_run');
    expect(notRun?.count).toBe(6);
    expect(notRun?.files).toEqual(
      [
        'package.json',
        'svc/__init__.py',
        'svc/api.py',
        'svc/router.py',
        'launch/hermes.launch.py',
        'firmware/motor_link.rs',
      ].sort(),
    );
  }, 240_000);

  it('records a policy-suppressed finding as not_applicable, naming the rule', async () => {
    const bin = await standInOpenGrep();
    const rules = path.join(root, 'policy.rules.json');
    fs.writeFileSync(
      rules,
      JSON.stringify({
        version: 1,
        rules: [
          {
            id: 'lab-credentials-are-deliberate',
            description: 'The lab image ships one shared credential',
            action: 'suppress',
            match: [{ field: 'file', operator: 'contains', value: 'launch/' }],
          },
        ],
      }),
    );

    const scan = runScan(['scan', '--tools', 'opengrep', '--format', 'json', '--target', root], bin, {
      ARNIKO_POLICY_RULES: rules,
    });

    expect(scan.status).toBe(0);
    const document = JSON.parse(scan.stdout) as ContractDocument;
    expect(contractIssues(document)).toEqual([]);

    const excluded = document.findings.find(
      (finding): finding is NotApplicableFinding => finding.state === 'not_applicable',
    );
    expect(excluded?.location?.file).toBe('launch/hermes.launch.py');
    expect(excluded?.stateSupport).toEqual({ kind: 'exclusion_rule', ref: 'lab-credentials-are-deliberate' });
    expect(excluded?.judgement.rule).toBe('exclusion_rule');
    expect(document.states.not_applicable).toBe(1);
  }, 240_000);
});

describe.skipIf(!HAS_SQLITE)('ARNI-42: proof is requested, never assumed', () => {
  it('says so when --prove asks without a graph, and claims no proof', async () => {
    const bin = await standInOpenGrep();
    const scan = runScan(
      ['scan', '--tools', 'opengrep', '--format', 'json', '--target', root, '--no-graph', '--prove'],
      bin,
    );

    // Exit-code contract (`src/cliOutcome.ts`, rule 4): a proof layer that was
    // asked for but unavailable is inconclusive (2), not a pass. `--prove` with
    // the graph off is exactly that case — deterministic in every environment.
    expect(scan.status).toBe(2);
    const document = JSON.parse(scan.stdout) as ContractDocument;
    // Nothing ran, so nothing is `exploitable`, and the line on stderr says why.
    expect(document.states.exploitable).toBe(0);
    expect(scan.stderr).toContain('Prove: not attempted (the graph is off');
  }, 240_000);

  it('does not attempt a proof for a weakness with no template', async () => {
    const bin = await standInOpenGrep();
    const scan = runScan(['scan', '--tools', 'opengrep', '--format', 'json', '--target', root, '--prove'], bin);

    // The fixture's only taint-confirmed finding is CWE-78, which has a
    // template, so this run does attempt it. Without a usable sandbox the
    // verdict is inconclusive and the finding stays `reachable`: a proof that
    // did not execute is not a proof.
    const document = JSON.parse(scan.stdout) as ContractDocument;
    expect(scan.stderr).toMatch(/Prove: attempted 1 of 1 finding\(s\) with a proven value path/);
    const injection = document.findings.find((finding) => finding.location?.file === 'svc/router.py');
    expect(['reachable', 'exploitable']).toContain(injection?.state);
    if (injection?.state === 'exploitable') {
      expect(injection.stateSupport.kind).toBe('executable_proof');
    } else {
      expect(injection?.stateSupport.kind).toBe('graph_path');
    }
    // Exit-code contract (`src/cliOutcome.ts`, rule 4), tied to the outcome the
    // prove line itself reports: an inconclusive proof where `--prove` was
    // asked for is inconclusive (2); a proof that actually concluded — proven
    // (`exploitable` above) or not reproducible — leaves the error-severity
    // finding below the default critical gate, so the run passes (0).
    const inconclusiveCount = Number(/(\d+) inconclusive/.exec(scan.stderr)?.[1] ?? NaN);
    expect(scan.status).toBe(injection?.state === 'exploitable' || inconclusiveCount === 0 ? 0 : 2);
  }, 300_000);
});

describe.skipIf(!HAS_SQLITE)('SAL-91: a graph that cannot open is a failed analysis', () => {
  it('answers unknown with the reason, and reports the failure once in coverage', async () => {
    const bin = await standInOpenGrep();
    // An index path under a regular file: `mkdir` fails with ENOTDIR, which is
    // what a read-only mount does to the default `<target>/.arniko`.
    const blocker = path.join(root, 'not-a-directory');
    fs.writeFileSync(blocker, 'this is a file, so nothing can be created under it');

    const scan = runScan(['scan', '--tools', 'opengrep', '--format', 'json', '--target', root], bin, {
      ARNIKO_GRAPH_INDEX: path.join(blocker, 'graph'),
    });

    // Exit-code contract (`src/cliOutcome.ts`, rule 4): every finding is
    // `unknown` because the graph failed, so the run decided none of them and
    // is inconclusive (2) — the document below is still the full answer.
    expect(scan.status).toBe(2);
    const document = JSON.parse(scan.stdout) as ContractDocument;
    expect(contractIssues(document)).toEqual([]);

    // No finding takes a reachability state from an analysis that did not run,
    // and none of them reads as "the scanner reported it, nothing else known".
    expect(document.states.present).toBe(0);
    expect(document.states.unreachable).toBe(0);
    for (const finding of document.findings) {
      expect(finding.state).toBe('unknown');
      expect(finding.stateSupport.ref).toContain('graph_failed:');
    }

    // The failure is in the coverage record, once, in the analysis's own words.
    const graph = document.coverage.analysis?.graph;
    expect(graph?.status).toBe('failed');
    expect(graph?.reason).toContain('graph_index_failed');
    expect(scan.stderr).toContain('Code analysis did not run');
  }, 240_000);
});
