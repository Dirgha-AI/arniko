/**
 * Report reading.
 *
 * The verdict comes from the assertions the framework reported, not from the
 * exit code. A check that fails to compile, cannot find its framework, or
 * crashes exits non-zero too, and treating that as a proof would make the
 * whole harness a generator of false positives.
 */

import type { FailedAssertion, FrameworkName } from './types.js';

const TAG = /ARNIKO_(?:PROOF|CONTROL):[a-z0-9-]+:[a-z0-9-]+/;

export interface ReportReading {
  /** Assertions the framework recorded as having run. */
  ran: number;
  failures: FailedAssertion[];
  /** A failure with no tag on it: the check itself broke, so the run proves nothing. */
  untaggedFailures: FailedAssertion[];
}

function tagOf(messages: string[]): string | null {
  for (const message of messages) {
    const match = TAG.exec(message);
    if (match) return match[0];
  }
  return null;
}

interface JsonAssertion {
  fullName?: string;
  title?: string;
  status?: string;
  failureMessages?: string[];
}

export function readJsonReport(raw: string, framework: FrameworkName): ReportReading | { reason: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    return { reason: `the ${framework} report was not valid JSON: ${(error as Error).message}` };
  }
  const results = (parsed as { testResults?: { name?: string; assertionResults?: JsonAssertion[] }[] }).testResults;
  if (!Array.isArray(results)) return { reason: `the ${framework} report has no testResults` };

  let ran = 0;
  const failures: FailedAssertion[] = [];
  const untaggedFailures: FailedAssertion[] = [];
  for (const file of results) {
    for (const assertion of file.assertionResults ?? []) {
      if (assertion.status === 'pending' || assertion.status === 'todo') continue;
      ran += 1;
      if (assertion.status !== 'failed') continue;
      const messages = assertion.failureMessages ?? [];
      const tag = tagOf(messages);
      const entry: FailedAssertion = {
        id: tag ?? 'untagged',
        message: messages.join('\n').slice(0, 4000) || `${assertion.fullName ?? assertion.title ?? 'assertion'} failed`,
        test: assertion.fullName ?? assertion.title ?? file.name ?? 'unknown test',
      };
      if (tag) failures.push(entry);
      else untaggedFailures.push(entry);
    }
  }
  return { ran, failures, untaggedFailures };
}

function decodeXml(value: string): string {
  return value
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

const FAILURE = /<failure\b[^>]*\bmessage="([^"]*)"|<failure\b[^>]*>([\s\S]*?)<\/failure>/;

/**
 * JUnit XML, which pytest writes for us with `--junit-xml`. Test cases are
 * scanned one at a time rather than with one regex, because a passing case
 * (<testcase ... />) followed by a failing one would otherwise be read as a
 * single case, and the failure would be attributed to the wrong test.
 */
export function readJUnitReport(raw: string): ReportReading {
  let ran = 0;
  const failures: FailedAssertion[] = [];
  const untaggedFailures: FailedAssertion[] = [];
  const cases = raw.split('<testcase').slice(1).map((part) => {
    const headerEnd = part.indexOf('>');
    if (headerEnd === -1) return { header: part, body: '' };
    const bodyEnd = part.indexOf('</testcase>');
    const selfClosing = part.slice(0, headerEnd).trimEnd().endsWith('/');
    return {
      header: part.slice(0, headerEnd),
      body: selfClosing || bodyEnd === -1 ? '' : part.slice(headerEnd + 1, bodyEnd),
    };
  });
  for (const testCase of cases) {
    const name = decodeXml(/(?:^|\s)name="([^"]*)"/.exec(testCase.header)?.[1] ?? 'unnamed test');
    const body = testCase.body;
    ran += 1;
    const failure = FAILURE.exec(body);
    if (!failure) continue;
    const message = decodeXml(failure[1] ?? failure[2] ?? '');
    const tag = tagOf([message]);
    const entry: FailedAssertion = {
      id: tag ?? 'untagged',
      message: message.slice(0, 4000),
      test: name,
    };
    if (tag) failures.push(entry);
    else untaggedFailures.push(entry);
  }
  return { ran, failures, untaggedFailures };
}
