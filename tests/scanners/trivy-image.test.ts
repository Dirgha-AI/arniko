/**
 * The container-image target: what the adapter asks trivy for, what it reports,
 * and the two ways an image scan finishes without answering the question.
 *
 * The documents replayed here are real captures from trivy 0.76.2 against
 * `alpine:3.19` (a normal OS image), a locally built `FROM scratch` image (no OS,
 * no package files) and a tag that does not exist. The stub binary replays them,
 * so the assertions hold on a machine with no trivy, no docker and no network.
 */

import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const captured = (path: string): string =>
  readFileSync(new URL(`../fixtures/output/${path}`, import.meta.url), 'utf8');

const ALPINE = captured('trivy/image-alpine-3.19.json');
const NO_PACKAGES = captured('trivy/image-no-packages.json');
/** trivy's log for that alpine:3.19 scan: `pkg_num=15` is the package count it matched. */
const ALPINE_LOG = captured('trivy/image-alpine-3.19.stderr');

/**
 * A `FROM scratch` image holding only an os-release file.
 *
 * The case a `Metadata.OS` check misses: an OS is detected, a result row is
 * written, and no package was read at all — `pkg_num=0`, which is the only place
 * trivy says so. Reported clean before the accounting keyed on it.
 */
const OS_RELEASE_ONLY = JSON.stringify({
  SchemaVersion: 2,
  ArtifactName: 'local/os-release-only:1',
  Metadata: {
    OS: { Family: 'alpine', Name: '3.19.9', EOSL: true },
    RepoDigests: [`local/os-release-only@sha256:${'d'.repeat(64)}`],
    Layers: [{ Digest: `sha256:${'e'.repeat(64)}` }],
  },
  Results: [{ Target: 'local/os-release-only:1 (alpine 3.19.9)', Class: 'os-pkgs', Type: 'alpine' }],
});
const OS_RELEASE_ONLY_LOG = [
  'WARN\tNo OS package is detected. Make sure you haven\'t deleted any files that contain information about the installed packages.',
  'INFO\tDetected OS\tfamily="alpine" version="3.19.9"',
  'INFO\t[alpine] Detecting vulnerabilities...\tos_version="3.19" repository="" pkg_num=0',
  'INFO\tNumber of language-specific files\tnum=0',
].join('\n');

/** A stub trivy that records its argv and replays `payload` and its log. */
function stub(payload: string, exitCode = 0, stderr = ''): { bin: string; argv: () => string[] } {
  const dir = mkdtempSync(join(tmpdir(), 'trivy-stub-'));
  const bin = join(dir, 'trivy');
  const argvFile = join(dir, 'argv');
  const stderrFile = join(dir, 'stderr');
  writeFileSync(stderrFile, stderr);
  writeFileSync(
    bin,
    `#!/bin/sh
if [ "$1" = "version" ] || [ "$1" = "--version" ]; then echo "Version: 0.76.2"; exit 0; fi
printf '%s\\n' "$@" > ${JSON.stringify(argvFile)}
cat <<'PAYLOAD'
${payload}
PAYLOAD
if [ -s ${JSON.stringify(stderrFile)} ]; then cat ${JSON.stringify(stderrFile)} >&2; fi
exit ${exitCode}
`,
  );
  chmodSync(bin, 0o755);
  return {
    bin,
    argv: () => readFileSync(argvFile, 'utf8').split('\n').filter((line) => line.length > 0),
  };
}

/**
 * A trivy cache holding one database record.
 *
 * The adapter reads `<cache>/db/metadata.json` to say which advisories a result
 * was matched against; `stale` ages it past its own next-update time, which is
 * the state an air-gapped install reaches after its first day.
 */
function cache(database: 'fresh' | 'stale' | null): string {
  const dir = mkdtempSync(join(tmpdir(), 'trivy-cache-'));
  if (database === null) return dir;
  mkdirSync(join(dir, 'db'), { recursive: true });
  const now = Date.now();
  const record = {
    Version: 2,
    NextUpdate: new Date(database === 'stale' ? now - 86_400_000 : now + 20 * 3_600_000).toISOString(),
    UpdatedAt: new Date(database === 'stale' ? now - 5 * 86_400_000 : now - 4 * 3_600_000).toISOString(),
    DownloadedAt: new Date(now - 4 * 3_600_000).toISOString(),
  };
  writeFileSync(join(dir, 'db', 'metadata.json'), JSON.stringify(record));
  return dir;
}

const image = (identifier = 'alpine:3.19') => ({ type: 'container' as const, identifier });

describe('trivy container target', () => {
  it('scans the image with trivy, and leaves the misconfiguration scanner out so the run stays offline', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const replay = stub(ALPINE, 0, ALPINE_LOG);
    const result = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('fresh') }).run(image());

    expect(result.status).toBe('completed');
    const argv = replay.argv();
    expect(argv[0]).toBe('image');
    expect(argv).toContain('alpine:3.19');
    // `misconfig` reads the image config against a checks bundle trivy downloads
    // on first use — a network fetch an image scan must not need.
    expect(argv[argv.indexOf('--scanners') + 1]).toBe('vuln,secret');
  });

  it('reports the digest it resolved, and attributes each finding to its package', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const replay = stub(ALPINE, 0, ALPINE_LOG);
    const result = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('fresh') }).run(image());

    expect(result.findings.length).toBe(7);
    const reported = result.metadata?.['image'] as Record<string, unknown>;
    expect(reported['digest']).toBe(
      'sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1',
    );
    expect(reported['os']).toEqual({ family: 'alpine', name: '3.19.9', eosl: true });
    expect(reported['database']).toMatchObject({ state: 'fresh', version: 2 });

    // Trivy names the artefact it read in `Results[].Target`, which for an image
    // is one label for every package in it. The package is what differs.
    const packages = result.findings.map((finding) => finding.location?.file);
    expect(packages).toContain('busybox@1.36.1-r20');
    expect(new Set(packages).size).toBeGreaterThan(1);
    expect(result.findings[0]?.metadata?.['layerDigest']).toMatch(/^sha256:/);
    expect(reported['layers']).toMatchObject({ reported: 1 });
    expect(reported['packages']).toMatchObject({ matched: 15 });
  });

  it('names what it could not inspect: an end-of-support distribution and no dependency files', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const replay = stub(ALPINE, 0, ALPINE_LOG);
    const result = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('fresh') }).run(image());

    const reported = result.metadata?.['image'] as Record<string, unknown> | undefined;
    const notInspected = reported?.['notInspected'] as string[];
    expect(notInspected.join('\n')).toContain('end-of-support');
    expect(notInspected.join('\n')).toContain('no dependency manifest or lockfile');
  });

  it('reports an image with no package axis as not applicable, and completes the rest of the scan', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const replay = stub(NO_PACKAGES, 0, captured('trivy/image-no-packages.stderr'));
    const result = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('fresh') }).run(
      image('local/scratch:1'),
    );

    // Trivy looked at the filesystem and found nothing to report. There is no
    // package database to enumerate, so that axis does not exist for this image
    // — which is a stated gap, not a clean result and not a failed scan.
    expect(result.status).toBe('completed');
    expect(result.findings).toEqual([]);
    const reported = result.metadata?.['image'] as Record<string, unknown>;
    const packages = reported['packages'] as Record<string, unknown>;
    expect(packages['state']).toBe('not_applicable');
    expect(String(packages['reason'])).toContain('no operating system was detected');
  });

  it('does not read an OS label as package coverage when no package database was read', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    // An os-release file and nothing else: trivy detects alpine, writes a result
    // row for it, matches no package, and exits 0. The row is not evidence.
    const replay = stub(OS_RELEASE_ONLY, 0, OS_RELEASE_ONLY_LOG);
    const result = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('fresh') }).run(
      image('local/os-release-only:1'),
    );

    const reported = result.metadata?.['image'] as Record<string, unknown> | undefined;
    const packages = reported?.['packages'] as Record<string, unknown>;
    expect(packages['state']).toBe('not_applicable');
    expect(String(packages['reason'])).toContain('found no installed-package database');
    // What must not happen is a completed run claiming a package axis it read
    // nothing for: `complete` is the claim, and it is the one this guards.
    expect(packages['state']).not.toBe('complete');
  });

  it('reports the package axis as not applicable when no feed covers the distribution version', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    // Packages in the image, nothing to compare them against: trivy logs an
    // empty `repository` beside a non-zero `pkg_num`. Zero findings here is not
    // an answer, so the axis is not applicable rather than complete.
    const uncovered = JSON.stringify({
      SchemaVersion: 2,
      ArtifactName: 'local/uncovered:1',
      Metadata: {
        OS: { Family: 'alpine', Name: '9.9.9' },
        RepoDigests: [`local/uncovered@sha256:${'f'.repeat(64)}`],
        Layers: [{ Digest: `sha256:${'a'.repeat(64)}` }],
      },
      Results: [{ Target: 'local/uncovered:1 (alpine 9.9.9)', Class: 'os-pkgs', Type: 'alpine' }],
    });
    const log = [
      'INFO\tDetected OS\tfamily="alpine" version="9.9.9"',
      'INFO\t[alpine] Detecting vulnerabilities...\tos_version="9.9" repository="" pkg_num=15',
      'INFO\tNumber of language-specific files\tnum=0',
    ].join('\n');
    const replay = stub(uncovered, 0, log);
    const result = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('fresh') }).run(
      image('local/uncovered:1'),
    );

    const reported = result.metadata?.['image'] as Record<string, unknown> | undefined;
    const packages = reported?.['packages'] as Record<string, unknown>;
    expect(packages['state']).toBe('not_applicable');
    expect(String(packages['reason'])).toContain('no advisory feed covers that distribution version');
  });

  it('fails when it cannot tell whether any package was matched', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    // No package count and no OS in the log: this is not "nothing to match", it
    // is "no evidence either way", and only that is a refusal.
    const replay = stub(ALPINE, 0, 'INFO\t[alpine] Detecting vulnerabilities...\tos_version="3.19" repository="3.19"');
    const quietSucceeded = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('fresh') }).run(image());

    expect(quietSucceeded.status).toBe('completed');
    const reported = quietSucceeded.metadata?.['image'] as Record<string, unknown> | undefined;
    const packages = reported?.['packages'] as Record<string, unknown>;
    expect(packages['state']).toBe('unknown');
  });

  it('does not report an empty image as clean when the advisory database has expired', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    // An OS was detected and nothing matched: a real answer against a database
    // that stopped tracking the distribution, so the absence proves nothing.
    const emptyButDetected = JSON.stringify({
      SchemaVersion: 2,
      ArtifactName: 'registry.example/app:1',
      Metadata: { OS: { Family: 'alpine', Name: '3.21.0' }, RepoDigests: ['registry.example/app@sha256:abc'] },
      Results: [{ Target: 'registry.example/app:1 (alpine 3.21.0)', Class: 'os-pkgs', Type: 'alpine' }],
    });
    const replay = stub(emptyButDetected, 0, 'INFO\t[alpine] Detecting vulnerabilities...\tpkg_num=15');
    const result = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('stale') }).run(
      image('registry.example/app:1'),
    );

    expect(result.status).toBe('failed');
    expect(result.reason).toContain('vulnerability database it used is not current');
    expect(result.reason).toContain('past its next-update time');
  });

  it('keeps findings found against an expired database, and says the database is stale', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const replay = stub(ALPINE, 0, ALPINE_LOG);
    const result = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('stale') }).run(image());

    expect(result.status).toBe('completed');
    expect(result.findings.length).toBe(7);
    const reported = result.metadata?.['image'] as Record<string, unknown>;
    expect(reported['database']).toMatchObject({ state: 'stale' });
    expect((reported['notInspected'] as string[]).join('\n')).toContain('vulnerability database expired');
  });

  it('fails on an image reference that does not exist, with trivy’s own words', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const dir = mkdtempSync(join(tmpdir(), 'trivy-missing-'));
    const bin = join(dir, 'trivy');
    const stderr = captured('trivy/image-unknown-ref.stderr');
    writeFileSync(
      bin,
      `#!/bin/sh
if [ "$1" = "version" ] || [ "$1" = "--version" ]; then echo "Version: 0.76.2"; exit 0; fi
cat <<'STDERR' >&2
${stderr}
STDERR
exit 1
`,
    );
    chmodSync(bin, 0o755);

    const result = await new TrivyScanner({ binary: bin, cacheDir: cache('fresh') }).run(
      image('alpine:doesnotexist-9.9'),
    );

    expect(result.status).toBe('failed');
    expect(result.failureKind).toBe('exit_nonzero');
    expect(result.findings).toEqual([]);
    expect(result.reason).toContain('MANIFEST_UNKNOWN');
  });

  it('reports no digest when trivy gave none, instead of inventing one', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const withoutDigest = JSON.stringify({
      SchemaVersion: 2,
      ArtifactName: 'app:latest',
      // An image id but no repo digest: the id is not the digest a registry
      // serves, so it is not offered as one.
      Metadata: { OS: { Family: 'debian', Name: '12' }, ImageID: 'sha256:1111111111111111111111111111111111111111111111111111111111111111' },
      Results: [
        {
          Target: 'app:latest (debian 12)',
          Class: 'os-pkgs',
          Vulnerabilities: [
            { VulnerabilityID: 'CVE-2024-1', PkgName: 'libc6', InstalledVersion: '2.36', Severity: 'HIGH' },
          ],
        },
      ],
    });
    const replay = stub(withoutDigest, 0, 'INFO\t[debian] Detecting vulnerabilities...\tpkg_num=4');
    const result = await new TrivyScanner({ binary: replay.bin, cacheDir: cache('fresh') }).run(image('app:latest'));

    expect(result.status).toBe('completed');
    const reported = result.metadata?.['image'] as Record<string, unknown> | undefined;
    expect(reported?.['digest']).toBeNull();
  });

  it('leaves a repository scan exactly as it was: fs, every scanner, the target as the location', async () => {
    const { TrivyScanner } = await import('../../src/scanners/trivy.js');
    const replay = stub(captured('trivy/trivy.json'));
    const result = await new TrivyScanner({ binary: replay.bin }).run({
      type: 'codebase',
      identifier: 'tests/fixtures/scan',
    });

    const argv = replay.argv();
    expect(argv[0]).toBe('fs');
    expect(argv[argv.indexOf('--scanners') + 1]).toBe('vuln,secret,misconfig');
    expect(result.status).toBe('completed');
    expect(result.findings[0]?.location?.file).toBe('Dockerfile');
    expect(result.metadata?.['image']).toBeUndefined();
  });
});
