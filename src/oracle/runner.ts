/**
 * Oracle runner: probe -> observations -> verdict -> evidence.
 *
 * The runner joins the injected collectors to the pure oracles. It never
 * judges a response itself except for the one oracle with no exported judge
 * object (`out-of-band`), which is decided here by the frozen contract in
 * `types.ts`: a received callback is `proved`, an absent callback is
 * `inconclusive/callback-not-received` and never a negative.
 *
 * Scope comes first. Every request the probe needs is judged by the injected
 * predicate before any collector is touched; a deny returns
 * `inconclusive/request-blocked-by-scope` with no evidence and no side effect.
 * A `proved` verdict is always backed by `DynamicEvidence` assembled through
 * `buildEvidence` from the transcripts actually used and those top-level scope
 * verdicts.
 */

import { canaryPattern, judgeCanary, toOracleResult, type CanaryObservation } from './canary.js';
import { differentialOracle, type DifferentialObservations } from './differential.js';
import { buildEvidence } from './evidence.js';
import type {
  CollectionOutcome,
  CollectionRequest,
  CollectorOptions,
  HttpCollector,
  OracleRunResult,
  OracleRunnerOptions,
} from './observation.js';
import { timingOracle, type TimingObservations } from './timing.js';
import type {
  AttackProbe,
  DynamicEvidence,
  OracleKind,
  OracleReason,
  OracleResult,
  Transcript,
} from './types.js';
import type { Mandate, ScopeRequest, ScopeVerdict } from '../scope/types.js';

type ProbeRequest = AttackProbe['request'];

const CREDENTIAL_HEADER = /authorization|cookie|api-key|token|secret/i;
const OOB_HOST_PLACEHOLDER = '{{OOB_HOST}}';

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isTranscript(value: Transcript | undefined): value is Transcript {
  return value !== undefined;
}

function shellQuoted(text: string): string {
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

/** A curl command a reviewer can run, with credential values redacted. */
function replayCommandFor(transcript: Transcript): string {
  const { request } = transcript;
  const parts = ['curl', '-sS', '-i', '-X', request.method.toUpperCase()];
  for (const name of Object.keys(request.headers).sort()) {
    const value = CREDENTIAL_HEADER.test(name) ? '<redacted>' : (request.headers[name] ?? '');
    parts.push('-H', shellQuoted(`${name}: ${value}`));
  }
  parts.push(shellQuoted(request.url));
  return parts.join(' ');
}

function inconclusiveRun(
  probe: AttackProbe,
  reason: OracleReason,
  detail: string,
): OracleRunResult {
  return { probe, result: { outcome: 'inconclusive', reason, detail }, evidence: null };
}

function provedRun(probe: AttackProbe, evidence: DynamicEvidence): OracleRunResult {
  return { probe, result: { outcome: 'proved', evidence }, evidence };
}

function evidenceFailureRun(probe: AttackProbe, error: unknown): OracleRunResult {
  return inconclusiveRun(
    probe,
    'step-errored',
    `a proved verdict could not be backed by evidence: ${errorMessage(error)}`,
  );
}

/** The target origin implied by the mandate's first usable selector and port list. */
function originUrl(mandate: Mandate): URL {
  const selector =
    mandate.selectors.find((entry) => entry.kind === 'host') ??
    mandate.selectors.find((entry) => entry.kind === 'suffix') ??
    mandate.selectors.find((entry) => entry.kind === 'cidr') ??
    mandate.selectors[0];
  let host = 'localhost';
  if (selector) {
    if (selector.kind === 'host') {
      host = selector.value;
    } else if (selector.kind === 'suffix') {
      host = selector.value.replace(/^\*?\./, '') || selector.value;
    } else if (selector.kind === 'cidr') {
      host = selector.value.split('/')[0] ?? 'localhost';
    }
  }
  const ports = mandate.ports.length > 0 ? mandate.ports : [443];
  const port = ports.includes(443) ? 443 : (ports[0] ?? 443);
  const insecure = port === 80 && mandate.allowInsecure;
  const scheme = insecure ? 'http' : 'https';
  const defaultPort = insecure ? 80 : 443;
  const authority = port === defaultPort ? host : `${host}:${port}`;
  return new URL(`${scheme}://${authority}/`);
}

function urlForPath(path: string, mandate: Mandate): URL {
  const trimmed = path.trim();
  if (/^https?:\/\//i.test(trimmed)) return new URL(trimmed);
  return new URL(trimmed.startsWith('/') ? trimmed : `/${trimmed}`, originUrl(mandate));
}

function scopeRequestFor(request: ProbeRequest, mandate: Mandate): ScopeRequest {
  const url = urlForPath(request.path, mandate);
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const port = url.port ? Number(url.port) : url.protocol === 'http:' ? 80 : 443;
  return {
    method: request.method.toUpperCase(),
    host,
    path: url.pathname || '/',
    port,
    insecure: url.protocol === 'http:',
  };
}

function collectionRequestFor(
  probeId: string,
  request: ProbeRequest,
  mandate: Mandate,
  options: OracleRunnerOptions,
): CollectionRequest {
  const url = urlForPath(request.path, mandate);
  return {
    probeId,
    method: request.method,
    url: url.toString(),
    ...(request.headers !== undefined ? { headers: request.headers } : {}),
    ...(request.body !== undefined ? { body: request.body } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.maxBodyBytes !== undefined ? { maxBodyBytes: options.maxBodyBytes } : {}),
  };
}

function collectorOptionsFor(options: OracleRunnerOptions): CollectorOptions {
  return {
    inScope: options.inScope,
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.maxBodyBytes !== undefined ? { maxBodyBytes: options.maxBodyBytes } : {}),
    ...(options.sink !== undefined ? { sink: options.sink } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(options.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
  };
}

function requireCollector(options: OracleRunnerOptions): HttpCollector {
  if (!options.collector) {
    throw new Error('no HTTP collector was configured for this oracle run');
  }
  return options.collector;
}

type ScopeCheck =
  | { readonly allowed: true; readonly verdicts: readonly ScopeVerdict[] }
  | { readonly allowed: false; readonly detail: string };

function checkScope(probe: AttackProbe, options: OracleRunnerOptions): ScopeCheck {
  const needed: Array<{ label: string; request: ProbeRequest }> = [
    { label: 'probe request', request: probe.request },
  ];
  if (
    (probe.oracle === 'differential' || probe.oracle === 'timing' || probe.oracle === 'state-diff') &&
    probe.comparison
  ) {
    needed.push({ label: 'comparison request', request: probe.comparison });
  }

  const verdicts: ScopeVerdict[] = [];
  for (const entry of needed) {
    const verdict = options.inScope(scopeRequestFor(entry.request, options.mandate));
    verdicts.push(verdict);
    if (verdict.decision === 'deny') {
      return {
        allowed: false,
        detail: `scope denied the ${entry.label}: ${verdict.reason}: ${verdict.detail}`,
      };
    }
  }
  return { allowed: true, verdicts };
}

function buildRunEvidence(
  oracle: OracleKind,
  transcripts: readonly Transcript[],
  scopeVerdicts: readonly ScopeVerdict[],
  options: OracleRunnerOptions,
): DynamicEvidence {
  const used = transcripts.filter(isTranscript);
  const primary = used[0];
  const replayCommand = primary ? replayCommandFor(primary) : '';
  const executedAt = options.now ? options.now().toISOString() : undefined;
  return buildEvidence({
    oracle,
    transcripts: used,
    replayCommand,
    scopeVerdicts,
    ...(executedAt !== undefined ? { executedAt } : {}),
  });
}

async function runDifferential(
  probe: AttackProbe,
  options: OracleRunnerOptions,
  scopeVerdicts: readonly ScopeVerdict[],
): Promise<OracleRunResult> {
  if (
    probe.expectedDifference === 'contains' &&
    (probe.expectedLiteral === undefined || probe.expectedLiteral === '')
  ) {
    return inconclusiveRun(
      probe,
      'step-errored',
      `probe ${probe.id} declares expectedDifference "contains" without an expectedLiteral; no request was sent`,
    );
  }

  const comparison = probe.comparison;
  if (!comparison) {
    return inconclusiveRun(
      probe,
      'baseline-missing',
      'a differential probe needs a comparison request; no baseline was declared',
    );
  }

  const baselineRequest = collectionRequestFor(probe.id, comparison, options.mandate, options);
  const candidateRequest = collectionRequestFor(probe.id, probe.request, options.mandate, options);

  let baselineOutcome: CollectionOutcome;
  let candidateOutcome: CollectionOutcome;
  if (options.differential) {
    const pair = await options.differential.compare(
      baselineRequest,
      candidateRequest,
      collectorOptionsFor(options),
    );
    baselineOutcome = pair.baseline;
    candidateOutcome = pair.candidate;
  } else {
    const collector = requireCollector(options);
    baselineOutcome = await collector.send(baselineRequest, collectorOptionsFor(options));
    candidateOutcome = await collector.send(candidateRequest, collectorOptionsFor(options));
  }

  // The frozen Transcript carries a body digest, not the response body text.
  // `contains` needs the text; attach it defensively where the collector put it
  // and leave a body-less transcript unchanged, so the judge returns
  // inconclusive rather than a guess.
  const observedBaseline =
    baselineOutcome.transcript !== undefined
      ? withResponseBody(baselineOutcome.transcript, baselineOutcome)
      : undefined;
  const observedCandidate =
    candidateOutcome.transcript !== undefined
      ? withResponseBody(candidateOutcome.transcript, candidateOutcome)
      : undefined;

  // `probe` is handed to the judge unchanged, so expectedDifference and
  // expectedLiteral reach the differential oracle exactly as declared.
  const observations: DifferentialObservations = {
    ...(observedBaseline !== undefined ? { baseline: observedBaseline } : {}),
    ...(observedCandidate !== undefined ? { candidate: observedCandidate } : {}),
    scopeVerdicts,
  };
  const judged = differentialOracle.judge(probe, observations);
  if (judged.outcome === 'proved') {
    try {
      const evidence = buildRunEvidence(
        'differential',
        [baselineOutcome.transcript, candidateOutcome.transcript].filter(isTranscript),
        scopeVerdicts,
        options,
      );
      return provedRun(probe, evidence);
    } catch (error) {
      return evidenceFailureRun(probe, error);
    }
  }
  return {
    probe,
    result: judged,
    evidence: judged.outcome === 'not-proved' ? judged.evidence : null,
  };
}

async function runTiming(
  probe: AttackProbe,
  options: OracleRunnerOptions,
  scopeVerdicts: readonly ScopeVerdict[],
): Promise<OracleRunResult> {
  if (!options.timing) {
    throw new Error('no timing sampler was configured for this oracle run');
  }
  const candidateRequest = collectionRequestFor(probe.id, probe.request, options.mandate, options);
  const candidateResult = await options.timing.sample(candidateRequest, 3, collectorOptionsFor(options));

  let baselineResult: Awaited<ReturnType<typeof options.timing.sample>> | undefined;
  if (probe.comparison) {
    const baselineRequest = collectionRequestFor(probe.id, probe.comparison, options.mandate, options);
    // As many baseline samples as candidate ones: the oracle compares the
    // candidate median against the baseline median, and a one-shot baseline
    // lets a single slow response decide a 4x comparison.
    baselineResult = await options.timing.sample(baselineRequest, 3, collectorOptionsFor(options));
  }

  const candidateTranscript = candidateResult.samples
    .map((sample) => sample.outcome.transcript)
    .find(isTranscript);
  const baselineTranscript = baselineResult?.samples
    .map((sample) => sample.outcome.transcript)
    .find(isTranscript) ?? undefined;

  const candidateElapsedMsSamples = candidateResult.samples.map((sample) => sample.elapsedMs);
  const baselineElapsedMsSamples = baselineResult?.samples.map((sample) => sample.elapsedMs);
  const elapsedMs = candidateResult.medianMs ?? undefined;
  const baselineElapsedMs = baselineResult?.medianMs ?? undefined;

  const observations: TimingObservations = {
    ...(baselineTranscript !== undefined ? { baseline: baselineTranscript } : {}),
    ...(candidateTranscript !== undefined ? { candidate: candidateTranscript } : {}),
    ...(elapsedMs !== undefined ? { elapsedMs } : {}),
    ...(baselineElapsedMs !== undefined ? { baselineElapsedMs } : {}),
    candidateElapsedMsSamples,
    ...(baselineElapsedMsSamples !== undefined ? { baselineElapsedMsSamples } : {}),
    scopeVerdicts,
  };
  const judged = timingOracle.judge(probe, observations);
  if (judged.outcome === 'proved') {
    try {
      const transcripts = [
        ...candidateResult.samples.map((sample) => sample.outcome.transcript),
        ...(baselineResult?.samples.map((sample) => sample.outcome.transcript) ?? []),
      ].filter(isTranscript);
      const evidence = buildRunEvidence('timing', transcripts, scopeVerdicts, options);
      return provedRun(probe, evidence);
    } catch (error) {
      return evidenceFailureRun(probe, error);
    }
  }
  return {
    probe,
    result: judged,
    evidence: judged.outcome === 'not-proved' ? judged.evidence : null,
  };
}

function substituteOobHost(text: string, host: string): string {
  return text.split(OOB_HOST_PLACEHOLDER).join(host);
}

async function runOutOfBand(
  probe: AttackProbe,
  options: OracleRunnerOptions,
  scopeVerdicts: readonly ScopeVerdict[],
): Promise<OracleRunResult> {
  if (!options.oob) {
    return inconclusiveRun(
      probe,
      'callback-not-received',
      'the out-of-band listener was not configured, so no callback could be issued or awaited',
    );
  }
  const collector = requireCollector(options);
  const oob = options.oob;
  const address = await oob.issue();

  const substituted: ProbeRequest = {
    method: probe.request.method,
    path: substituteOobHost(probe.request.path, address.host),
    ...(probe.request.headers !== undefined
      ? {
          headers: Object.fromEntries(
            Object.entries(probe.request.headers).map(([name, value]) => [
              name,
              substituteOobHost(value, address.host),
            ]),
          ),
        }
      : {}),
    ...(probe.request.body !== undefined
      ? { body: substituteOobHost(probe.request.body, address.host) }
      : {}),
  };
  const request = collectionRequestFor(probe.id, substituted, options.mandate, options);
  const outcome = await collector.send(request, collectorOptionsFor(options));
  const callback = await oob.waitFor(address.correlationId, probe.timingThresholdMs ?? 5000);

  if (!callback) {
    const suffix = outcome.error ? `; the request also failed: ${outcome.error}` : '';
    return inconclusiveRun(
      probe,
      'callback-not-received',
      `no callback arrived for correlation id ${address.correlationId} within ${probe.timingThresholdMs ?? 5000}ms${suffix}`,
    );
  }

  try {
    const evidence = buildRunEvidence(
      'out-of-band',
      outcome.transcript ? [outcome.transcript] : [],
      scopeVerdicts,
      options,
    );
    return provedRun(probe, evidence);
  } catch (error) {
    return evidenceFailureRun(probe, error);
  }
}

function withResponseBody(transcript: Transcript, outcome: CollectionOutcome): Transcript {
  const bodyText = responseBodyText(outcome);
  if (bodyText === undefined) return transcript;
  return {
    ...transcript,
    response: { ...transcript.response, bodyText },
  } as Transcript;
}

function findCanaryValue(request: ProbeRequest): string | undefined {
  if (request.body) {
    const match = request.body.match(canaryPattern());
    if (match?.[0]) return match[0];
  }
  for (const value of Object.values(request.headers ?? {})) {
    const match = value.match(canaryPattern());
    if (match?.[0]) return match[0];
  }
  return undefined;
}

type OutcomeWithBody = CollectionOutcome & {
  readonly bodyText?: unknown;
  readonly response?: { readonly bodyText?: unknown };
  readonly collected?: { readonly bodyText?: unknown };
  readonly collectedResponse?: { readonly bodyText?: unknown };
};

/**
 * The frozen `CollectionOutcome` carries a transcript (a body digest), not the
 * response body text the canary scan needs. `CollectedResponse.bodyText` is
 * exported beside it, so accept the body wherever a collector attaches it;
 * absence leaves the scan inconclusive, never a negative.
 */
function responseBodyText(outcome: CollectionOutcome): string | undefined {
  const carrier = outcome as OutcomeWithBody;
  if (typeof carrier.bodyText === 'string') return carrier.bodyText;
  for (const nested of [carrier.response, carrier.collected, carrier.collectedResponse]) {
    if (nested && typeof nested.bodyText === 'string') return nested.bodyText;
  }
  return undefined;
}

async function runCanary(
  probe: AttackProbe,
  options: OracleRunnerOptions,
  scopeVerdicts: readonly ScopeVerdict[],
): Promise<OracleRunResult> {
  const collector = requireCollector(options);
  const canaryValue = findCanaryValue(probe.request) ?? options.canaryValues?.[probe.id];
  const request = collectionRequestFor(probe.id, probe.request, options.mandate, options);
  const outcome = await collector.send(request, collectorOptionsFor(options));

  if (!outcome.transcript) {
    const suffix = outcome.error ? `: ${outcome.error}` : '';
    return inconclusiveRun(
      probe,
      'step-errored',
      `the canary request produced no transcript${suffix}`,
    );
  }
  if (!canaryValue) {
    return inconclusiveRun(
      probe,
      'no-discriminating-difference',
      'canary-not-observed: no planted canary value was found in the probe request body or headers, so the response could not be scanned for it',
    );
  }

  const body = responseBodyText(outcome) ?? '';
  const observation: CanaryObservation = {
    locus: 'reflected',
    source: outcome.transcript.evidenceRef || `${probe.request.method.toUpperCase()} ${outcome.transcript.request.url}`,
    text: body,
  };
  const judgement = judgeCanary(canaryValue, [observation]);
  if (judgement.outcome === 'proved') {
    try {
      const evidence = buildRunEvidence(
        'canary',
        [outcome.transcript],
        scopeVerdicts,
        options,
      );
      return { probe, result: toOracleResult(judgement, evidence), evidence };
    } catch (error) {
      return evidenceFailureRun(probe, error);
    }
  }
  return { probe, result: toOracleResult(judgement), evidence: null };
}

async function runStateDiff(
  probe: AttackProbe,
  options: OracleRunnerOptions,
  scopeVerdicts: readonly ScopeVerdict[],
): Promise<OracleRunResult> {
  const comparison = probe.comparison;
  if (!comparison) {
    return inconclusiveRun(
      probe,
      'second-identity-unavailable',
      'a state-diff probe needs the second identity request in `comparison`; none was declared',
    );
  }

  const firstRequest = collectionRequestFor(probe.id, probe.request, options.mandate, options);
  const secondRequest = collectionRequestFor(probe.id, comparison, options.mandate, options);

  let firstOutcome: CollectionOutcome;
  let secondOutcome: CollectionOutcome;
  if (options.differential) {
    const pair = await options.differential.compare(
      firstRequest,
      secondRequest,
      collectorOptionsFor(options),
    );
    firstOutcome = pair.baseline;
    secondOutcome = pair.candidate;
  } else {
    const collector = requireCollector(options);
    firstOutcome = await collector.send(firstRequest, collectorOptionsFor(options));
    secondOutcome = await collector.send(secondRequest, collectorOptionsFor(options));
  }

  if (!firstOutcome.transcript || !secondOutcome.transcript) {
    return inconclusiveRun(
      probe,
      'second-identity-unavailable',
      'one or both identity requests produced no transcript, so the second identity could not be compared',
    );
  }

  const judgementProbe: AttackProbe = { ...probe, oracle: 'differential' };
  const judged = differentialOracle.judge(judgementProbe, {
    baseline: firstOutcome.transcript,
    candidate: secondOutcome.transcript,
  });
  if (judged.outcome === 'inconclusive') {
    return { probe, result: judged, evidence: null };
  }
  try {
    const evidence = buildRunEvidence(
      'state-diff',
      [firstOutcome.transcript, secondOutcome.transcript],
      scopeVerdicts,
      options,
    );
    if (judged.outcome === 'proved') {
      return provedRun(probe, evidence);
    }
    return { probe, result: { outcome: 'not-proved', evidence }, evidence };
  } catch (error) {
    return evidenceFailureRun(probe, error);
  }
}

/**
 * Run one probe against its declared oracle, returning the verdict and the
 * evidence that backs it.
 */
export async function runProbe(
  probe: AttackProbe,
  options: OracleRunnerOptions,
): Promise<OracleRunResult> {
  let scope: ScopeCheck;
  try {
    scope = checkScope(probe, options);
  } catch (error) {
    return inconclusiveRun(
      probe,
      'step-errored',
      `the scope predicate could not judge the probe request: ${errorMessage(error)}`,
    );
  }
  if (!scope.allowed) {
    return inconclusiveRun(probe, 'request-blocked-by-scope', scope.detail);
  }

  try {
    switch (probe.oracle) {
      case 'differential':
        return await runDifferential(probe, options, scope.verdicts);
      case 'timing':
        return await runTiming(probe, options, scope.verdicts);
      case 'out-of-band':
        return await runOutOfBand(probe, options, scope.verdicts);
      case 'canary':
        return await runCanary(probe, options, scope.verdicts);
      case 'state-diff':
        return await runStateDiff(probe, options, scope.verdicts);
      default:
        return inconclusiveRun(
          probe,
          'step-errored',
          `probe ${probe.id} declares an unknown oracle kind: ${JSON.stringify(probe.oracle)}`,
        );
    }
  } catch (error) {
    return inconclusiveRun(
      probe,
      'step-errored',
      `oracle run for probe ${probe.id} failed: ${errorMessage(error)}`,
    );
  }
}

export interface OracleRunner {
  run(probe: AttackProbe): Promise<OracleRunResult>;
}

/** Bind runner options once and return the reusable `{ run }` facade. */
export function createOracleRunner(options: OracleRunnerOptions): OracleRunner {
  return {
    run: (probe: AttackProbe) => runProbe(probe, options),
  };
}
