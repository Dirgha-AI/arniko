/**
 * The static half of the no-telemetry proof.
 *
 * Arniko has no telemetry client and no setting that would turn one on, so the
 * check is the strongest form available: no telemetry SDK is a dependency, no
 * source file imports one, no source file hard-codes a collector endpoint, and
 * the bundle module itself reaches for no network module at all. The runtime
 * half is `egress-blocked.test.ts`, which makes every egress path throw during
 * a full scan.
 *
 * A finding here means a dependency or an endpoint was added, not that a test
 * needs a new exception. If a future product decision adds opt-in telemetry, it
 * needs its own decision record and an explicit disabled-by-default switch that
 * this test can read.
 */

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..', '..');

function sourceFiles(dir: string): string[] {
  const files: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) files.push(...sourceFiles(path));
    else if (name.endsWith('.ts')) files.push(path);
  }
  return files;
}

const TELEMETRY_SDK =
  /^(?:@?sentry|posthog|@?segment|@?amplitude|mixpanel|@?datadog|dd-trace|newrelic|@?bugsnag|rollbar|@?honeycomb|@opentelemetry|hot-shots|statsd|@?logrocket|@?fullstory|@?heap)/i;

const TELEMETRY_HOSTS = [
  'posthog.com',
  'sentry.io',
  'segment.io',
  'google-analytics.com',
  'googletagmanager.com',
  'amplitude.com',
  'mixpanel.com',
  'honeycomb.io',
  'bugsnag.com',
  'rollbar.com',
  'newrelic.com',
  'statsd',
];

const IMPORT = /(?:from\s+|require\(\s*|import\(\s*)['"]([^'"]+)['"]/g;

describe('no telemetry', () => {
  const files = sourceFiles(join(ROOT, 'src'));

  it('has no telemetry SDK in the dependency list', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
    };
    const names = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies, ...pkg.optionalDependencies });
    expect(names.filter((name) => TELEMETRY_SDK.test(name))).toEqual([]);
  });

  it('imports no telemetry SDK anywhere in src', () => {
    const offenders: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, 'utf8');
      for (const match of text.matchAll(IMPORT)) {
        const specifier = match[1] as string;
        if (TELEMETRY_SDK.test(specifier)) offenders.push(`${relative(ROOT, file)} imports ${specifier}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it('hard-codes no telemetry collector host', () => {
    // A monitoring vendor's API host is not by itself a telemetry signal:
    // `src/secrets/validate.ts` contacts the provider that issued a credential,
    // and only when the operator asked for validation. A real telemetry client
    // would arrive as an SDK import, which the check above refuses. Datadog is
    // therefore absent from this list and covered by the `dd-trace` import.
    const offenders: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, 'utf8').toLowerCase();
      for (const host of TELEMETRY_HOSTS) {
        if (text.includes(host)) offenders.push(`${relative(ROOT, file)} names ${host}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it('gives the bundle module no network module and no fetch', () => {
    const bundleFiles = files.filter((file) => relative(ROOT, file).startsWith('src/bundle/'));
    expect(bundleFiles.length).toBeGreaterThan(0);
    const offenders: string[] = [];
    for (const file of bundleFiles) {
      const text = readFileSync(file, 'utf8');
      for (const match of text.matchAll(IMPORT)) {
        const specifier = match[1] as string;
        if (/^node:(?:http|https|http2|net|tls|dns|dgram)$/.test(specifier)) offenders.push(`${relative(ROOT, file)} imports ${specifier}`);
      }
      if (/\bfetch\s*\(/.test(text)) offenders.push(`${relative(ROOT, file)} calls fetch`);
    }
    expect(offenders).toEqual([]);
  });
});
