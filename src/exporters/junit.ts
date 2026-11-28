/**
 * JUnit XML, for the CI systems that read test results and have no SARIF reader.
 *
 * The mapping is the one every scanner-that-shoots-itself-in-the-foot report
 * avoids: a finding is a failing test case, a suppressed finding is a skipped
 * one, and a scanner that did not run is **not** an absent test. A scanner that
 * broke emits an `error` case and a scanner that was skipped emits a `skipped`
 * case, both naming the reason. An empty report therefore means "scanned, found
 * nothing", which is the only reading a CI dashboard may draw from it.
 *
 * The output is validated against the Ant JUnitReport schema
 * (`schema/external/junit.xsd`): `<testsuites>` carries no attributes,
 * `<testsuite>` requires package, id, name, timestamp, hostname, tests, failures,
 * errors and time, and `<properties>` comes before any test case.
 */

import { coverageLine, isSuppressed } from '../contract/present.js';
import type { ContractDocument, ContractFinding } from '../contract/types.js';
import { escapeXml, junitTimestamp } from './xml.js';

export interface JunitOptions {
  /** The engine version, when the caller knows it. */
  toolVersion?: string;
}

function seconds(ms: number | null): string {
  return ((ms ?? 0) / 1000).toFixed(3);
}

function findingDetail(finding: ContractFinding): string {
  const lines = [`state: ${finding.state}`, `severity: ${finding.severity}`, `confidence: ${finding.judgement.confidence}`];
  if (finding.location) {
    lines.push(`location: ${finding.location.file}${finding.location.line === null ? '' : `:${finding.location.line}`}`);
  }
  if (finding.path) {
    lines.push(`path: ${finding.path.hops.map((hop) => `${hop.qualifiedName} (${hop.file}:${hop.line})`).join(' -> ')}`);
  }
  if (finding.cwe) lines.push(`cwe: ${finding.cwe}`);
  if (finding.remediation) lines.push(`fix: ${finding.remediation}`);
  lines.push(`message: ${finding.message}`);
  return lines.join('\n');
}

function testCase(finding: ContractFinding): string {
  const classname = finding.rule ? `${finding.scanner}.${finding.rule}` : finding.scanner;
  const name = escapeXml(finding.title);
  const where = escapeXml(finding.location?.file ?? '(scan-wide)');

  if (finding.suppression) {
    const record = finding.suppression;
    const message = `excluded by ${record.kind} ${record.source} on ${record.recordedAt}: ${record.reason}`;
    return [
      `      <testcase classname="${escapeXml(classname)}" name="${name}" time="0.000">`,
      `        <skipped message="${escapeXml(message)}">${escapeXml(`${where}\n${findingDetail(finding)}`)}</skipped>`,
      '      </testcase>',
    ].join('\n');
  }

  return [
    `      <testcase classname="${escapeXml(classname)}" name="${name}" time="0.000">`,
    `        <failure type="${escapeXml(finding.state)}" message="${escapeXml(`${finding.message} (${where})`)}">${escapeXml(
      findingDetail(finding),
    )}</failure>`,
    '      </testcase>',
  ].join('\n');
}

/**
 * The scanner's own words for the suite's stderr stream. The Ant schema requires
 * the element, so it is always written, and it always says something true.
 */
function scannerDiagnostic(entry: ContractDocument['scanners'][number]): string {
  if (entry.reason) return `${entry.id}: ${entry.reason}`;
  return `${entry.id} completed in ${entry.durationMs ?? 0}ms with ${entry.findings} findings`;
}

/** One scanner that did not run, as a case a reader cannot mistake for a pass. */
function scannerCase(entry: ContractDocument['scanners'][number]): string {
  const name = `${entry.id} did not run to completion`;
  const message = entry.reason ?? (entry.status === 'skipped' ? 'the scanner was not available' : 'the scanner failed');
  if (entry.status === 'failed') {
    return [
      `      <testcase classname="arniko.scanner" name="${escapeXml(name)}" time="${seconds(entry.durationMs)}">`,
      `        <error type="${escapeXml(entry.failureKind ?? 'internal')}" message="${escapeXml(message)}">${escapeXml(
        `${entry.id} did not complete, so anything it would have found is missing from this report.`,
      )}</error>`,
      '      </testcase>',
    ].join('\n');
  }
  return [
    `      <testcase classname="arniko.scanner" name="${escapeXml(name)}" time="0.000">`,
    `        <skipped message="${escapeXml(message)}">${escapeXml(
      `${entry.id} did not look at the target (${entry.skipReason ?? 'unsupported_target'}), so anything it would have found is missing from this report.`,
    )}</skipped>`,
    '      </testcase>',
  ].join('\n');
}

export function junitFromContract(document: ContractDocument, options: JunitOptions = {}): string {
  const timestamp = junitTimestamp(document.scan.completedAt ?? document.scan.startedAt);
  const suites: string[] = [];

  for (const [index, entry] of document.scanners.entries()) {
    const findings = document.findings.filter((finding) => finding.scanner === entry.id);
    const unresolved = entry.status === 'completed' ? [] : [scannerCase(entry)];
    // A failed scanner is an `error` case, not a failing finding: the two mean
    // different things to a CI dashboard, and one case cannot be both.
    const failures = findings.filter((finding) => !isSuppressed(finding)).length;
    const skipped = findings.filter(isSuppressed).length + (entry.status === 'skipped' ? 1 : 0);
    const cases = [...findings.map(testCase), ...unresolved];
    // The schema requires a case inside every suite, and a scanner that ran and
    // found nothing is worth a passing case anyway: it is the row that proves the
    // scanner was asked.
    if (cases.length === 0) {
      cases.push(
        `      <testcase classname="arniko.scanner" name="${escapeXml(`${entry.id} completed with no findings`)}" time="${seconds(
          entry.durationMs,
        )}"/>`,
      );
    }

    suites.push(
      [
        `  <testsuite package="arniko.${escapeXml(entry.id)}" id="${index}" name="${escapeXml(entry.id)}" timestamp="${timestamp}" hostname="arniko" tests="${cases.length}" failures="${failures}" errors="${
          entry.status === 'failed' ? 1 : 0
        }" skipped="${skipped}" time="${seconds(entry.durationMs)}">`,
        '    <properties>',
        `      <property name="arniko.scan.id" value="${escapeXml(document.scan.id)}"/>`,
        `      <property name="arniko.contract" value="${escapeXml(document.schema)}"/>`,
        `      <property name="arniko.engine.version" value="${escapeXml(options.toolVersion ?? document.engine.version)}"/>`,
        `      <property name="arniko.coverage" value="${escapeXml(coverageLine(document))}"/>`,
        '    </properties>',
        ...cases,
        `    <system-out>${escapeXml(coverageLine(document))}</system-out>`,
        `    <system-err>${escapeXml(scannerDiagnostic(entry))}</system-err>`,
        '  </testsuite>',
      ].join('\n'),
    );
  }

  // A finding whose scanner never reported an entry would otherwise be missing
  // from the report, and a report that drops a finding is the failure the whole
  // contract exists to prevent. The suite is named after the scanner so the
  // reader sees it is a finding without a status line of its own.
  const known = new Set(document.scanners.map((entry) => entry.id));
  const orphans = document.findings.filter((finding) => !known.has(finding.scanner));
  if (orphans.length > 0) {
    const byScanner = new Map<string, ContractFinding[]>();
    for (const finding of orphans) {
      const bucket = byScanner.get(finding.scanner);
      if (bucket) bucket.push(finding);
      else byScanner.set(finding.scanner, [finding]);
    }
    for (const [scanner, findings] of byScanner) {
      const failureCount = findings.filter((finding) => !isSuppressed(finding)).length;
      suites.push(
        [
          `  <testsuite package="arniko.${escapeXml(scanner)}" id="${suites.length}" name="${escapeXml(scanner)}" timestamp="${timestamp}" hostname="arniko" tests="${findings.length}" failures="${failureCount}" errors="0" skipped="${
            findings.length - failureCount
          }" time="0.000">`,
          '    <properties>',
          `      <property name="arniko.scan.id" value="${escapeXml(document.scan.id)}"/>`,
          `      <property name="arniko.note" value="${escapeXml(`${scanner} reported findings without a scanner status entry`)}"/>`,
          '    </properties>',
          ...findings.map(testCase),
          `    <system-out>${escapeXml(coverageLine(document))}</system-out>`,
          `    <system-err>${escapeXml(`${scanner} reported findings without a scanner status entry`)}</system-err>`,
          '  </testsuite>',
        ].join('\n'),
      );
    }
  }

  return ['<?xml version="1.0" encoding="UTF-8"?>', '<testsuites>', ...suites, '</testsuites>', ''].join('\n');
}
