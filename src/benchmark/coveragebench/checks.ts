/**
 * The checks CoverageBench runs on one scenario, and the cross-scenario checks.
 *
 * The three questions the benchmark exists to answer:
 *
 * 1. Is every requested scanner listed with its status?
 * 2. Does a run where nothing completed exit non-zero with a named reason?
 * 3. Does a clean repository look different from a missing scanner?
 *
 * Each check returns a pass/fail with the evidence in its detail, so a failing
 * matrix cell names what was expected and what the run actually said.
 */

import type {
  CheckResult,
  CrossCheckResult,
  RunCapture,
  Scenario,
  ScenarioResult,
} from './types.js';

function includesAll(text: string, needles: readonly string[] | undefined): string[] {
  return (needles ?? []).filter((needle) => !text.includes(needle));
}

function excludesAll(text: string, needles: readonly string[] | undefined): string[] {
  return (needles ?? []).filter((needle) => text.includes(needle));
}

function check(id: string, title: string, ok: boolean, detail: string): CheckResult {
  return { id, title, status: ok ? 'pass' : 'fail', detail };
}

function sorted(values: readonly string[]): string[] {
  return [...values].sort((a, b) => a.localeCompare(b));
}

function sameSet(left: readonly string[], right: readonly string[]): boolean {
  return JSON.stringify(sorted(left)) === JSON.stringify(sorted(right));
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** The coverage sentence the run printed, from the stream that carries it. */
export function coverageLineOf(capture: RunCapture): string | null {
  const text = capture.format === 'json' ? capture.stderr : capture.stdout;
  return text.split('\n').find((line) => line.startsWith('Coverage: ')) ?? null;
}

export function evaluateScenario(scenario: Scenario, json: RunCapture, table?: RunCapture): CheckResult[] {
  const expect = scenario.expect;
  const doc = json.document;
  const checks: CheckResult[] = [];

  checks.push(
    check(
      'exit-code',
      'Exit code matches',
      json.exitCode === expect.exitCode,
      `exit ${json.exitCode ?? 'none'} (expected ${expect.exitCode})`
    )
  );

  if (!doc) {
    const detail = `the JSON document did not parse: ${json.parseError ?? 'no document'}`;
    checks.push(check('scanners-listed', 'Every requested scanner listed with a status', false, detail));
    checks.push(check('scanner-status', 'Each scanner status matches the scenario', false, detail));
    checks.push(check('coverage-line', 'Coverage line and counts match', false, detail));
    checks.push(check('named-reason', 'Nothing-completed run exits non-zero with a named reason', false, detail));
    checks.push(check('no-false-clean', 'No false-clean wording', false, detail));
    checks.push(check('file-census', 'File census matches', false, detail));
    checks.push(check('headline', 'Headline present or absent as expected', false, detail));
  } else {
    checks.push(scannersListed(scenario, json, doc));
    checks.push(scannerStatus(scenario, doc));
    checks.push(coverageLine(scenario, json, doc));
    checks.push(namedReason(scenario, json, doc));
    checks.push(noFalseClean(scenario, json, doc));
    checks.push(fileCensus(scenario, json, doc));
    checks.push(headline(scenario, json));
  }

  const gateMissing = includesAll(json.stderr, expect.gateIncludes);
  checks.push(
    check(
      'gate-sentence',
      'Gate sentence matches',
      gateMissing.length === 0,
      gateMissing.length === 0
        ? expect.gateIncludes.join(' ')
        : `stderr is missing ${gateMissing.map((entry) => `"${entry}"`).join(', ')}`
    )
  );

  checks.push(humanSurface(scenario, table));
  return checks;
}

function scannersListed(
  scenario: Scenario,
  json: RunCapture,
  doc: NonNullable<RunCapture['document']>
): CheckResult {
  const problems: string[] = [];
  const ids = doc.scanners.map((row) => row.id);
  for (const tool of scenario.tools) {
    const count = ids.filter((id) => id === tool).length;
    if (count !== 1) problems.push(`${tool} appears ${count} time(s) in scanners[]`);
  }
  if (ids.length !== scenario.tools.length) {
    problems.push(`scanners[] has ${ids.length} row(s) for ${scenario.tools.length} requested`);
  }
  if (JSON.stringify(ids) !== JSON.stringify(sorted(ids))) problems.push('scanners[] is not sorted by id');
  for (const row of doc.scanners) {
    if (!['completed', 'skipped', 'failed'].includes(row.status)) {
      problems.push(`${row.id} has status '${row.status}'`);
    }
  }
  if (doc.coverage.requested !== scenario.tools.length) {
    problems.push(`coverage.requested is ${doc.coverage.requested}, expected ${scenario.tools.length}`);
  }
  const sum = doc.coverage.completed + doc.coverage.skipped + doc.coverage.failed;
  if (sum !== doc.coverage.requested) {
    problems.push(`completed+skipped+failed is ${sum}, requested is ${doc.coverage.requested}`);
  }
  const skipped = doc.scanners.filter((row) => row.status === 'skipped').map((row) => row.id);
  const failed = doc.scanners.filter((row) => row.status === 'failed').map((row) => row.id);
  if (!sameSet(doc.coverage.skippedScanners, skipped)) {
    problems.push(
      `skippedScanners is [${doc.coverage.skippedScanners.join(', ')}], rows say [${skipped.join(', ')}]`
    );
  }
  if (!sameSet(doc.coverage.failedScanners, failed)) {
    problems.push(`failedScanners is [${doc.coverage.failedScanners.join(', ')}], rows say [${failed.join(', ')}]`);
  }
  for (const tool of scenario.tools) {
    const rowPattern = new RegExp(`^${escapeRegExp(tool)}\\s*\\|\\s*(completed|skipped|failed)\\b`, 'm');
    const match = rowPattern.exec(json.stderr);
    if (!match) {
      problems.push(`the scanner status table does not list ${tool} with a status`);
    } else {
      const expected = scenario.expect.scanners[tool]?.status;
      if (expected && match[1] !== expected) {
        problems.push(`the scanner status table lists ${tool} as '${match[1]}', expected '${expected}'`);
      }
    }
  }
  return check(
    'scanners-listed',
    'Every requested scanner listed with a status',
    problems.length === 0,
    problems.length === 0
      ? `${scenario.tools.length} of ${scenario.tools.length} requested scanners listed with a status`
      : problems.join('; ')
  );
}

function scannerStatus(scenario: Scenario, doc: NonNullable<RunCapture['document']>): CheckResult {
  const problems: string[] = [];
  for (const [tool, expected] of Object.entries(scenario.expect.scanners)) {
    const row = doc.scanners.find((entry) => entry.id === tool);
    if (!row) {
      problems.push(`${tool} is missing from scanners[]`);
      continue;
    }
    if (row.status !== expected.status) {
      problems.push(`${tool} status is '${row.status}', expected '${expected.status}'`);
    }
    const expectedSkip = expected.status === 'skipped' ? (expected.skipReason ?? null) : null;
    if (row.skipReason !== expectedSkip) {
      problems.push(
        `${tool} skipReason is ${JSON.stringify(row.skipReason)}, expected ${JSON.stringify(expectedSkip)}`
      );
    }
    const expectedFailure = expected.status === 'failed' ? (expected.failureKind ?? null) : null;
    if (row.failureKind !== expectedFailure) {
      problems.push(
        `${tool} failureKind is ${JSON.stringify(row.failureKind)}, expected ${JSON.stringify(expectedFailure)}`
      );
    }
    if ('version' in expected && row.version !== expected.version) {
      problems.push(`${tool} version is ${JSON.stringify(row.version)}, expected ${JSON.stringify(expected.version)}`);
    }
    const missing = includesAll(row.reason ?? '', expected.reasonIncludes);
    if (missing.length > 0) {
      problems.push(`${tool} reason is missing ${missing.map((entry) => `"${entry}"`).join(', ')}`);
    }
  }
  const summary = Object.entries(scenario.expect.scanners)
    .map(([tool, expected]) => `${tool}: ${expected.status}`)
    .join(', ');
  return check(
    'scanner-status',
    'Each scanner status matches the scenario',
    problems.length === 0,
    problems.length === 0 ? summary : problems.join('; ')
  );
}

function coverageLine(
  scenario: Scenario,
  json: RunCapture,
  doc: NonNullable<RunCapture['document']>
): CheckResult {
  const expect = scenario.expect;
  const problems: string[] = [];
  const actual = coverageLineOf(json);
  if (actual !== expect.coverageLine) {
    problems.push(
      `stderr coverage line is ${JSON.stringify(actual)}, expected ${JSON.stringify(expect.coverageLine)}`
    );
  }
  for (const key of ['requested', 'completed', 'skipped', 'failed'] as const) {
    if (doc.coverage[key] !== expect.coverage[key]) {
      problems.push(`coverage.${key} is ${doc.coverage[key]}, expected ${expect.coverage[key]}`);
    }
  }
  return check(
    'coverage-line',
    'Coverage line and counts match',
    problems.length === 0,
    problems.length === 0 ? expect.coverageLine : problems.join('; ')
  );
}

function namedReason(
  scenario: Scenario,
  json: RunCapture,
  doc: NonNullable<RunCapture['document']>
): CheckResult {
  const expect = scenario.expect;
  const problems: string[] = [];
  if (expect.nothingCompleted) {
    if (json.exitCode === 0 || json.exitCode === null) {
      problems.push(`exit code is ${json.exitCode ?? 'none'}, expected non-zero`);
    }
    if (doc.scan.status !== 'failed') problems.push(`scan.status is '${doc.scan.status}', expected 'failed'`);
    const error = doc.scan.error ?? '';
    if (!error.startsWith('no scanner completed a scan:')) {
      problems.push(`scan.error does not start with "no scanner completed a scan:" (got ${JSON.stringify(error.slice(0, 80))})`);
    }
    for (const needle of expect.scanErrorIncludes ?? []) {
      if (!error.includes(needle)) problems.push(`scan.error is missing "${needle}"`);
    }
    if (!json.stderr.includes('Scan did not run: no scanner completed a scan:')) {
      problems.push('stderr does not contain "Scan did not run: no scanner completed a scan:"');
    }
    const missing = includesAll(json.stderr, expect.stderrIncludes);
    if (missing.length > 0) problems.push(`stderr is missing ${missing.map((entry) => `"${entry}"`).join(', ')}`);
    const present = excludesAll(json.stderr, expect.stderrExcludes);
    if (present.length > 0) problems.push(`stderr contains ${present.map((entry) => `"${entry}"`).join(', ')}`);
    return check(
      'named-reason',
      'Nothing-completed run exits non-zero with a named reason',
      problems.length === 0,
      problems.length === 0
        ? `exit ${json.exitCode}; scan.error names every scanner: ${error.slice(0, 140)}${error.length > 140 ? '…' : ''}`
        : problems.join('; ')
    );
  }
  if (doc.scan.status !== expect.scanStatus) {
    problems.push(`scan.status is '${doc.scan.status}', expected '${expect.scanStatus}'`);
  }
  if (doc.scan.error !== null) {
    problems.push(`scan.error is ${JSON.stringify(doc.scan.error)}, expected null`);
  }
  if (json.stderr.includes('Scan did not run')) {
    problems.push('stderr says "Scan did not run" for a run where a scanner completed');
  }
  const missing = includesAll(json.stderr, expect.stderrIncludes);
  if (missing.length > 0) problems.push(`stderr is missing ${missing.map((entry) => `"${entry}"`).join(', ')}`);
  const present = excludesAll(json.stderr, expect.stderrExcludes);
  if (present.length > 0) problems.push(`stderr contains ${present.map((entry) => `"${entry}"`).join(', ')}`);
  return check(
    'named-reason',
    'Run status and surface sentences match',
    problems.length === 0,
    problems.length === 0 ? `scan.status ${doc.scan.status}; exit ${json.exitCode}` : problems.join('; ')
  );
}

function noFalseClean(
  scenario: Scenario,
  json: RunCapture,
  doc: NonNullable<RunCapture['document']>
): CheckResult {
  const expect = scenario.expect;
  const problems: string[] = [];
  if (expect.nothingCompleted) {
    if (json.stderr.includes('No findings in the analysed subset')) {
      problems.push('stderr prints a "No findings in the analysed subset" headline');
    }
    if (json.stderr.includes('Gate: passed')) problems.push('stderr prints "Gate: passed"');
    if (/no findings detected/i.test(json.stderr)) problems.push('stderr says "No findings detected"');
    if (/scan complete/i.test(json.stderr)) problems.push('stderr says "Scan complete"');
    if (doc.findings.length !== 0) problems.push(`findings has ${doc.findings.length} entries`);
    if (doc.summary.total !== 0) problems.push(`summary.total is ${doc.summary.total}`);
    if (doc.coverage.complete !== false) {
      problems.push(`coverage.complete is ${String(doc.coverage.complete)}, expected false`);
    }
    return check(
      'no-false-clean',
      'No false-clean wording',
      problems.length === 0,
      problems.length === 0
        ? 'no findings headline, no pass sentence, coverage.complete false'
        : problems.join('; ')
    );
  }
  if (json.stderr.includes('Scan did not run')) problems.push('stderr says "Scan did not run"');
  if (doc.findings.length !== expect.findings) {
    problems.push(`findings has ${doc.findings.length} entries, expected ${expect.findings}`);
  }
  if (doc.summary.total !== expect.findings) {
    problems.push(`summary.total is ${doc.summary.total}, expected ${expect.findings}`);
  }
  if (expect.findings === 0 && expect.headline && !json.stderr.includes(expect.headline)) {
    problems.push(`stderr is missing the headline "${expect.headline}"`);
  }
  return check(
    'no-false-clean',
    'No false-clean wording',
    problems.length === 0,
    problems.length === 0 ? `${doc.findings.length} findings; headline names the denominator` : problems.join('; ')
  );
}

function fileCensus(
  scenario: Scenario,
  json: RunCapture,
  doc: NonNullable<RunCapture['document']>
): CheckResult {
  const expect = scenario.expect.analysis;
  const problems: string[] = [];
  const analysis = doc.coverage.analysis;
  if (!analysis) {
    problems.push('coverage.analysis is null');
  } else {
    if (analysis.seen !== expect.seen) problems.push(`seen is ${analysis.seen}, expected ${expect.seen}`);
    if (analysis.indexed !== expect.indexed) problems.push(`indexed is ${analysis.indexed}, expected ${expect.indexed}`);
    const reasons = analysis.notAnalysed.map((group) => group.reason);
    if (JSON.stringify(sorted(reasons)) !== JSON.stringify(sorted(expect.reasons))) {
      problems.push(
        `notAnalysed reasons are [${reasons.join(', ')}], expected [${expect.reasons.join(', ')}]`
      );
    }
    const grouped = analysis.notAnalysed.reduce((total, group) => total + group.count, 0);
    if (analysis.indexed + grouped !== analysis.seen) {
      problems.push(`indexed (${analysis.indexed}) + notAnalysed (${grouped}) != seen (${analysis.seen})`);
    }
    const listed: string[] = [];
    for (const group of analysis.notAnalysed) {
      if (group.files.length === 0) problems.push(`notAnalysed group '${group.reason}' lists no files`);
      if (group.count < group.files.length) {
        problems.push(
          `notAnalysed group '${group.reason}' counts ${group.count} but lists ${group.files.length} file(s)`
        );
      }
      if (JSON.stringify(group.files) !== JSON.stringify(sorted(group.files))) {
        problems.push(`notAnalysed group '${group.reason}' files are not sorted`);
      }
      listed.push(...group.files);
    }
    if (new Set(listed).size !== listed.length) problems.push('notAnalysed lists a file more than once');
  }
  const missing = includesAll(json.stderr, expect.lineIncludes);
  if (missing.length > 0) problems.push(`stderr is missing ${missing.map((entry) => `"${entry}"`).join(', ')}`);
  return check(
    'file-census',
    'File census matches',
    problems.length === 0,
    problems.length === 0
      ? `seen ${expect.seen}, indexed ${expect.indexed}, notAnalysed [${expect.reasons.join(', ')}]`
      : problems.join('; ')
  );
}

function headline(scenario: Scenario, json: RunCapture): CheckResult {
  const expected = scenario.expect.headline;
  if (expected === null) {
    const ok = !json.stderr.includes('No findings in the analysed subset');
    return check(
      'headline',
      'Headline present or absent as expected',
      ok,
      ok
        ? 'no findings headline, as expected for a run where nothing completed'
        : 'stderr prints a findings headline for a run where nothing completed'
    );
  }
  const ok = json.stderr.includes(expected);
  return check(
    'headline',
    'Headline present or absent as expected',
    ok,
    ok ? expected : `stderr is missing "${expected}"`
  );
}

function humanSurface(scenario: Scenario, table: RunCapture | undefined): CheckResult {
  if (!scenario.table) {
    return {
      id: 'human-surface',
      title: 'Table surface matches',
      status: 'n/a',
      detail: 'no table run is defined for this scenario',
    };
  }
  if (!table) {
    return check('human-surface', 'Table surface matches', false, 'the table run was not captured');
  }
  const problems: string[] = [];
  if (table.exitCode !== scenario.table.exitCode) {
    problems.push(`table exit is ${table.exitCode ?? 'none'}, expected ${scenario.table.exitCode}`);
  }
  const output = `${table.stdout}\n${table.stderr}`;
  const missing = includesAll(output, scenario.table.includes);
  if (missing.length > 0) problems.push(`table output is missing ${missing.map((entry) => `"${entry}"`).join(', ')}`);
  const present = excludesAll(output, scenario.table.excludes);
  if (present.length > 0) problems.push(`table output contains ${present.map((entry) => `"${entry}"`).join(', ')}`);
  for (const tool of scenario.tools) {
    const rowPattern = new RegExp(`^${escapeRegExp(tool)}\\s*\\|\\s*(completed|skipped|failed)\\b`, 'm');
    const match = rowPattern.exec(table.stdout);
    const expected = scenario.expect.scanners[tool]?.status;
    if (!match) {
      problems.push(`table stdout does not list ${tool} with a status`);
    } else if (expected && match[1] !== expected) {
      problems.push(`table stdout lists ${tool} as '${match[1]}', expected '${expected}'`);
    }
  }
  if (scenario.expect.nothingCompleted && table.stdout.includes('STATE | SEVERITY | CONFIDENCE')) {
    problems.push('table stdout prints a findings table for a run where nothing completed');
  }
  if (
    !scenario.expect.nothingCompleted &&
    scenario.expect.findings === 0 &&
    scenario.expect.headline &&
    !table.stdout.includes(scenario.expect.headline)
  ) {
    problems.push(`table stdout is missing the headline "${scenario.expect.headline}"`);
  }
  return check(
    'human-surface',
    'Table surface matches',
    problems.length === 0,
    problems.length === 0 ? `exit ${table.exitCode}; table surface carries the expected sentences` : problems.join('; ')
  );
}

export function buildScenarioResult(scenario: Scenario, json: RunCapture, table?: RunCapture): ScenarioResult {
  const checks = evaluateScenario(scenario, json, table);
  return {
    id: scenario.id,
    title: scenario.title,
    description: scenario.description,
    repo: scenario.repo,
    tools: scenario.tools,
    shims: scenario.shims,
    json,
    ...(table ? { table } : {}),
    actual: {
      exitCode: json.exitCode,
      scanStatus: json.document?.scan.status ?? null,
      scanError: json.document?.scan.error ?? null,
      coverageLine: coverageLineOf(json),
    },
    checks,
    pass: checks.every((entry) => entry.status !== 'fail'),
  };
}

export function evaluateCrossChecks(results: readonly ScenarioResult[]): CrossCheckResult[] {
  const byId = new Map(results.map((result) => [result.id, result]));
  const checks: CrossCheckResult[] = [];
  const notSelected = (ids: readonly string[]): string[] => ids.filter((id) => !byId.has(id));

  const clean = byId.get('clean-repo');
  const missing = byId.get('binary-missing');
  if (!clean || !missing) {
    checks.push({
      id: 'clean-vs-missing',
      title: 'A clean repository looks different from a missing scanner',
      status: 'n/a',
      detail: `not run: ${notSelected(['clean-repo', 'binary-missing']).join(', ')} not selected`,
    });
  } else {
    const problems: string[] = [];
    const cleanDoc = clean.json.document;
    const missingDoc = missing.json.document;
    if (clean.json.exitCode !== 0) problems.push(`clean exit is ${clean.json.exitCode}, expected 0`);
    if (missing.json.exitCode !== 2) problems.push(`missing exit is ${missing.json.exitCode}, expected 2`);
    if (clean.json.exitCode === missing.json.exitCode) problems.push('clean and missing exit with the same code');
    if (cleanDoc?.coverage.complete !== true) {
      problems.push(`clean coverage.complete is ${String(cleanDoc?.coverage.complete)}, expected true`);
    }
    if (missingDoc?.coverage.complete !== false) {
      problems.push(`missing coverage.complete is ${String(missingDoc?.coverage.complete)}, expected false`);
    }
    if (!clean.json.stderr.includes('No findings in the analysed subset: 3 of 3 scanners completed.')) {
      problems.push('clean stderr does not carry the complete-coverage headline');
    }
    if (!clean.json.stderr.includes('Gate: passed.')) problems.push('clean stderr does not carry "Gate: passed."');
    for (const phrase of ['Scan did not run', 'did not run to completion', 'binary missing']) {
      if (clean.json.stderr.includes(phrase)) problems.push(`clean stderr contains "${phrase}"`);
    }
    if (!missing.json.stderr.includes('Scan did not run: no scanner completed a scan:')) {
      problems.push('missing stderr does not carry "Scan did not run: no scanner completed a scan:"');
    }
    if (!missing.json.stderr.includes('Gate: not judged.')) {
      problems.push('missing stderr does not carry "Gate: not judged."');
    }
    for (const phrase of ['No findings in the analysed subset', 'Gate: passed.']) {
      if (missing.json.stderr.includes(phrase)) problems.push(`missing stderr contains "${phrase}"`);
    }
    for (const tool of ['opengrep', 'bandit']) {
      if (!(missingDoc?.scan.error ?? '').includes(tool)) problems.push(`missing scan.error does not name ${tool}`);
    }
    if (clean.actual.coverageLine === missing.actual.coverageLine) {
      problems.push('clean and missing print the same coverage line');
    }
    checks.push({
      id: 'clean-vs-missing',
      title: 'A clean repository looks different from a missing scanner',
      status: problems.length === 0 ? 'pass' : 'fail',
      detail:
        problems.length === 0
          ? `clean exits 0 with "${clean.actual.coverageLine}"; missing exits 2 with "${missing.actual.coverageLine}"`
          : problems.join('; '),
    });
  }

  const empty = byId.get('empty-repo');
  const unsupported = byId.get('unsupported-languages');
  if (!empty || !unsupported || !missing) {
    checks.push({
      id: 'empty-and-unsupported-vs-missing',
      title: 'An empty repository and an unsupported-language repository look different from a missing scanner',
      status: 'n/a',
      detail: `not run: ${notSelected(['empty-repo', 'unsupported-languages', 'binary-missing']).join(', ')} not selected`,
    });
  } else {
    const problems: string[] = [];
    if (empty.json.exitCode !== 0) problems.push(`empty exit is ${empty.json.exitCode}, expected 0`);
    if (!empty.json.stderr.includes('No source file was seen to analyse.')) {
      problems.push('empty stderr does not say no source file was seen');
    }
    if (empty.json.stderr.includes('Scan did not run')) problems.push('empty stderr says "Scan did not run"');
    if (unsupported.json.exitCode !== 0) problems.push(`unsupported exit is ${unsupported.json.exitCode}, expected 0`);
    if (!unsupported.json.stderr.includes('not in a modelled language')) {
      problems.push('unsupported stderr does not name the unmodelled language');
    }
    if (unsupported.json.stderr.includes('Scan did not run')) {
      problems.push('unsupported stderr says "Scan did not run"');
    }
    if (empty.actual.coverageLine === missing.actual.coverageLine) {
      problems.push('empty and missing print the same coverage line');
    }
    if (unsupported.actual.coverageLine === missing.actual.coverageLine) {
      problems.push('unsupported and missing print the same coverage line');
    }
    checks.push({
      id: 'empty-and-unsupported-vs-missing',
      title: 'An empty repository and an unsupported-language repository look different from a missing scanner',
      status: problems.length === 0 ? 'pass' : 'fail',
      detail:
        problems.length === 0
          ? `empty: "${empty.actual.coverageLine}"; unsupported: "${unsupported.actual.coverageLine}"`
          : problems.join('; '),
    });
  }

  return checks;
}
