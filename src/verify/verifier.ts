/**
 * The verifier.
 *
 * A finding in, a proof record out. The verifier resolves the target from
 * source, generates a check for its CWE, runs that check in a sandbox, and
 * reads the result. Exactly three verdicts exist:
 *
 *   proven            the check ran, the control passed, and the payload
 *                     produced the effect the check looks for
 *   not-reproducible  the check ran, the control passed, the effect did not
 *                     happen
 *   inconclusive      anything else: no template, no sandbox, a timeout, a
 *                     broken check, a failed control
 *
 * Only `proven` may move a finding to `exploitable`. See `state.ts`.
 */

import { randomUUID } from 'crypto';
import { existsSync } from 'fs';
import { isAbsolute, join, relative, resolve, sep } from 'path';
import { detectFramework, frameworkBinary, hasPackage } from './manifest.js';
import { probe } from './probe.js';
import { readJUnitReport, readJsonReport, type ReportReading } from './reports.js';
import {
  NODE_IMAGE,
  PYTHON_IMAGE,
  checkArtifact,
  copyProject,
  createScratch,
  removeScratch,
  runInSandbox,
  sandboxAvailable,
  writeCheckFile,
  type SandboxImage,
} from './sandbox.js';
import { TEMPLATES } from './templates/index.js';
import {
  SUPPORTED_CWES,
  type ExecutionResult,
  type GeneratedCheck,
  type ProofCwe,
  type ProofRecord,
  type ReachabilitySummary,
  type ResolvedTarget,
  type SupportedCwe,
  type VerificationRequest,
  type Verdict,
  type Verifier,
} from './types.js';

const DEFAULT_TIMEOUT_MS = 60_000;
const DEFAULT_MEMORY_MB = 512;

/** Accepts `CWE-89`, `cwe-89` and bare `89`, and returns null for anything else. */
export function normaliseCwe(value: string | undefined): SupportedCwe | null {
  if (!value) return null;
  const digits = /(?:cwe[-_ ]?)?(\d+)/i.exec(value.trim())?.[1];
  if (!digits) return null;
  const candidate = `CWE-${digits}` as SupportedCwe;
  return SUPPORTED_CWES.includes(candidate) ? candidate : null;
}

/**
 * The reporter is requested on the command line, not in the config file: the
 * verdict is read from the report the framework wrote, so the flags that
 * produce it belong where they cannot be version-dependent.
 *
 * `deps` links the runtime's packages in instead of mounting them writable, and
 * the link is per entry into a directory the sandbox owns: vitest 5 (vite) writes
 * a bundled config under `<root>/node_modules/.vite-temp` before it runs, and a
 * `node_modules` that is itself a symlink to the read-only `/deps` mount fails
 * that write with EROFS. The packages stay read-only; only the directory is
 * writable.
 */
function depsLink(): string {
  return [
    'for root in /work/app /work/check; do',
    'mkdir -p "$root/node_modules";',
    'for entry in /deps/node_modules/* /deps/node_modules/.bin; do',
    'ln -sfn "$entry" "$root/node_modules/$(basename "$entry")";',
    'done;',
    'done;',
  ].join(' ');
}

function commandFor(framework: GeneratedCheck['framework']): string {
  const link = depsLink();
  if (framework === 'vitest') {
    return `${link} node /deps/node_modules/vitest/vitest.mjs run --config /work/check/vitest.config.mjs --reporter=json --outputFile=/work/check/report.json`;
  }
  if (framework === 'jest') {
    return `${link} node /deps/node_modules/jest/bin/jest.js --config /work/check/jest.config.cjs --json --outputFile=/work/check/report.json --ci`;
  }
  return 'python3 -m pytest /work/check/arniko_proof_test.py -p no:cacheprovider -q --junit-xml=/work/check/report.xml';
}

interface Outcome {
  verdict: Verdict;
  reason: string;
  assertion?: ProofRecord['assertion'];
}

/** Read the run: only a tagged proof assertion that actually failed is a proof. */
function classify(execution: ExecutionResult, check: GeneratedCheck, reading: ReportReading | { reason: string }): Outcome {
  if (execution.timedOut) {
    return {
      verdict: 'inconclusive',
      reason: `the check exceeded the ${execution.wallClockLimitMs}ms wall-clock limit and was killed; a timeout proves nothing`,
    };
  }
  if ('reason' in reading) {
    return { verdict: 'inconclusive', reason: `the check produced no readable report: ${reading.reason}` };
  }
  if (reading.ran < check.minAssertions) {
    return {
      verdict: 'inconclusive',
      reason: `the check has ${check.minAssertions} assertion(s) and the reporter saw ${reading.ran}; an assertion that never ran proves nothing`,
    };
  }
  const controlFailed = reading.failures.filter((failure) => failure.id === check.controlAssertion);
  if (controlFailed.length > 0) {
    const first = controlFailed[0];
    return {
      verdict: 'inconclusive',
      reason: `the harness control assertion failed (${first?.test}: ${first?.message.split('\n')[0] ?? ''}); the check did not reach the code as intended`,
    };
  }
  const proofFailed = reading.failures.filter((failure) => failure.id === check.proofAssertion);
  if (proofFailed.length > 0 && execution.exitCode !== 0) {
    const first = proofFailed[0];
    return {
      verdict: 'proven',
      reason: `the check ran ${reading.ran} assertion(s), the control passed, and ${first?.test ?? 'the proof assertion'} failed: the effect occurred`,
      assertion: first,
    };
  }
  if (execution.exitCode === 0) {
    return {
      verdict: 'not-reproducible',
      reason: `the check ran ${reading.ran} assertion(s) and the payload produced no effect`,
    };
  }
  const broken = reading.untaggedFailures[0] ?? reading.failures[0];
  return {
    verdict: 'inconclusive',
    reason: `the check exited ${execution.exitCode ?? 'non-zero'} without reporting the proof assertion: ${broken?.message.split('\n')[0] ?? (execution.stderr.trim().split('\n').slice(-1)[0] ?? 'no output')}`,
  };
}

function moduleSpecifierFor(language: ResolvedTarget['language'], relativePath: string): string {
  if (language === 'python') {
    return relativePath.replace(/\.py$/, '').split(sep).join('.').replace(/\.__init__$/, '');
  }
  return `/work/app/${relativePath.split(sep).join('/')}`;
}

function imageFor(language: ResolvedTarget['language']): SandboxImage {
  return language === 'python' ? PYTHON_IMAGE : NODE_IMAGE;
}

export function createVerifier(options: { timeoutMs?: number; memoryMb?: number } = {}): Verifier {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const memoryMb = options.memoryMb ?? DEFAULT_MEMORY_MB;

  return {
    async verify(request: VerificationRequest): Promise<ProofRecord> {
      const runId = randomUUID();
      const startedAt = new Date().toISOString();
      const base: Omit<ProofRecord, 'verdict' | 'reason'> = {
        runId,
        // Every record this module produces came from calling the enclosing
        // function with a tainted argument. A record that drove the route says
        // `http_request`; see `src/verify/request`.
        mechanism: 'function_call',
        cwe: normaliseCwe(request.finding.cwe) ?? ('CWE-0' as ProofCwe),
        finding: request.finding,
        startedAt,
        finishedAt: startedAt,
      };
      // J0 has veto power on reachability, and it is cheaper than a container.
      // Asked once, up front, so that every record below carries the graph's
      // answer even when the run ends inconclusive for another reason: the
      // caller paid for that answer, and a sandbox that could not start is no
      // reason to drop it.
      const reachability = await askGraph(request);

      const inconclusive = (reason: string, extra: Partial<ProofRecord> = {}): ProofRecord => ({
        ...base,
        verdict: 'inconclusive',
        reason,
        ...(reachability.status === 'unavailable' ? {} : { reachability }),
        ...extra,
        finishedAt: new Date().toISOString(),
      });

      if (reachability.status === 'analysed' && reachability.reachable === false) {
        return inconclusive(
          `the code graph analysed this finding and found no path to the sink, so it is not verified (analysis ${reachability.analysisId})`,
          { reachability },
        );
      }

      const projectRoot = resolve(request.projectRoot ?? process.cwd());
      const frameworkRoot = resolve(request.frameworkRoot ?? projectRoot);

      const cwe = normaliseCwe(request.finding.cwe);
      if (!cwe) {
        return inconclusive(
          `'${request.finding.cwe ?? '(none)'}' is not one of the CWEs with a template: ${SUPPORTED_CWES.join(', ')}`,
        );
      }
      base.cwe = cwe;

      const absolutePath = isAbsolute(request.finding.file) ? request.finding.file : resolve(projectRoot, request.finding.file);
      if (!existsSync(absolutePath)) {
        return inconclusive(`the finding names ${request.finding.file}, which does not exist under ${projectRoot}`);
      }
      const relativePath = relative(projectRoot, absolutePath);
      if (relativePath.startsWith('..') || isAbsolute(relativePath)) {
        return inconclusive(`${absolutePath} is outside the project root ${projectRoot}`);
      }

      const detection = request.framework
        ? { ok: true as const, detection: { name: request.framework, language: 'typescript' as const, evidence: 'requested by the caller' } }
        : detectFramework(projectRoot, absolutePath);
      if (!detection.ok) return inconclusive(detection.reason);
      const framework = detection.detection;

      const probed = probe({ absolutePath, line: request.finding.line, cwe, language: framework.language });
      if (!probed.resolved) return inconclusive(probed.reason);

      const target: ResolvedTarget = {
        file: relativePath,
        line: request.finding.line,
        cwe,
        framework: framework.name,
        language: framework.language,
        symbol: probed.symbol,
        params: probed.params,
        taintedParams: probed.taintedParams,
        sinkCall: probed.sinkCall,
        async: probed.async,
        driver: probed.driver,
        moduleSpecifier: moduleSpecifierFor(framework.language, relativePath),
        sandboxPath: relativePath.split(sep).join('/'),
      };

      const generated = TEMPLATES[cwe](target, runId);
      if ('unsupported' in generated) {
        return inconclusive(generated.unsupported, { target: targetSummary(target) });
      }
      const check = generated;

      if (framework.name !== 'pytest' && !frameworkBinary(frameworkRoot, framework.name)) {
        return inconclusive(
          `${framework.name} is not installed under ${join(frameworkRoot, 'node_modules')}; the generated check cannot run`,
          { target: targetSummary(target), check: checkSummary(check) },
        );
      }

      if (framework.name === 'jest' && framework.language === 'typescript' && !hasPackage(frameworkRoot, 'ts-jest')) {
        return inconclusive(
          `a TypeScript target under jest needs ts-jest to parse the generated check, and ts-jest is not installed under ${join(frameworkRoot, 'node_modules')}`,
          { target: targetSummary(target), check: checkSummary(check) },
        );
      }

      const sandbox = await sandboxAvailable();
      if (!sandbox.ok) {
        return inconclusive(`no sandbox available: ${sandbox.reason}`, { target: targetSummary(target), check: checkSummary(check) });
      }

      const scratch = createScratch(runId);
      const appDir = join(scratch, 'app');
      const checkDir = join(scratch, 'check');
      try {
        const copied = copyProject(projectRoot, appDir);
        if (!copied.ok) {
          return inconclusive(copied.reason, { target: targetSummary(target), check: checkSummary(check) });
        }
        for (const file of check.files) writeCheckFile(checkDir, file.path, file.contents);

        const execution = await runInSandbox({
          image: imageFor(framework.language),
          projectRoot,
          appDir,
          checkDir,
          frameworkRoot: framework.name === 'pytest' ? undefined : frameworkRoot,
          command: commandFor(check.framework),
          timeoutMs,
          memoryMb,
        });
        if (!execution.ok) {
          return inconclusive(execution.reason, { target: targetSummary(target), check: checkSummary(check) });
        }

        const reportPath = framework.language === 'python' ? 'report.xml' : 'report.json';
        const raw = checkArtifact(checkDir, reportPath);
        const reading: ReportReading | { reason: string } = raw
          ? framework.language === 'python'
            ? readJUnitReport(raw)
            : readJsonReport(raw, check.framework)
          : { reason: `no ${reportPath} was written (exit code ${execution.result.exitCode}); stderr: ${execution.result.stderr.trim().split('\n').slice(-3).join(' | ')}` };

        const outcome = classify(execution.result, check, reading);
        return {
          ...base,
          verdict: outcome.verdict,
          reason: outcome.reason,
          target: targetSummary(target),
          check: checkSummary(check),
          execution: execution.result,
          ...(reachability.status === 'unavailable' ? {} : { reachability }),
          ...(outcome.assertion ? { assertion: outcome.assertion } : {}),
          finishedAt: new Date().toISOString(),
        };
      } finally {
        // Set ARNIKO_VERIFY_KEEP_SCRATCH=1 to inspect the generated check and its report.
        if (!process.env.ARNIKO_VERIFY_KEEP_SCRATCH) removeScratch(scratch);
        else process.stderr.write(`[verify] scratch kept at ${scratch}\n`);
      }
    },
  };
}

/**
 * Ask the graph, through the provider the scan pipeline uses, or take the answer
 * the caller already has. Nothing here decides reachability on its own.
 */
async function askGraph(request: VerificationRequest): Promise<ReachabilitySummary> {
  if (request.reachabilityResult) {
    const result = request.reachabilityResult;
    return {
      id: 'graph',
      version: 'provided',
      status: result.status,
      ...(result.status === 'analysed' ? { reachable: result.reachable, sinkConfirmed: result.sinkConfirmed, analysisId: result.analysisId } : {}),
      ...(result.status === 'inconclusive' ? { analysisId: result.analysisId, reason: result.reason } : {}),
      ...(result.status === 'unavailable' ? { reason: result.reason } : {}),
    };
  }
  const provider = request.reachabilityProvider;
  if (!provider) {
    return { id: 'graph', version: 'absent', status: 'unavailable', reason: 'no reachability provider was supplied' };
  }
  const probe = await provider.probe(providerQuery(request.finding));
  return {
    id: provider.id,
    version: provider.version,
    status: probe.status,
    ...(probe.status === 'analysed' ? { reachable: probe.reachable, sinkConfirmed: probe.sinkConfirmed, analysisId: probe.analysisId } : {}),
    ...(probe.status === 'inconclusive' ? { analysisId: probe.analysisId, reason: probe.reason } : {}),
    ...(probe.status === 'unavailable' ? { reason: probe.reason } : {}),
  };
}

/** The question the provider is asked about this finding. */
export function providerQuery(finding: VerificationRequest['finding']): {
  findingId: string;
  scanner: string;
  rule: string | null;
  file: string | null;
  line: number | null;
  title: string;
} {
  return {
    findingId: finding.id ?? `${finding.file}:${finding.line}`,
    scanner: finding.scanner ?? 'custom',
    rule: finding.rule ?? null,
    file: finding.file,
    line: finding.line,
    title: finding.title ?? `${finding.cwe ?? 'finding'} at ${finding.file}:${finding.line}`,
  };
}

function targetSummary(target: ResolvedTarget): NonNullable<ProofRecord['target']> {
  return {
    file: target.file,
    line: target.line,
    symbol: target.symbol,
    params: target.params,
    taintedParams: target.taintedParams,
    sinkCall: target.sinkCall,
    framework: target.framework,
    ...(target.driver ? { driver: target.driver } : {}),
  };
}

function checkSummary(check: GeneratedCheck): NonNullable<ProofRecord['check']> {
  return {
    framework: check.framework,
    description: check.description,
    files: check.files,
    command: [commandFor(check.framework)],
  };
}

/** `arniko verify` calls this. */
export async function verifyFinding(request: VerificationRequest): Promise<ProofRecord> {
  return createVerifier().verify(request);
}
