/**
 * The toolchain the image claims to carry, checked against the binaries that are
 * actually installed.
 *
 * A testbed that drifts is a testbed whose results cannot be compared across
 * weeks, so this file fails when a binary is missing, when a binary reports a
 * version other than the pin, or when a database the scans rely on is absent or
 * older than the allowed age.
 */
import { describe, expect, it } from 'vitest';
import { IN_TESTBED, hasBinary, missingBinaries, testbedManifest, versionOutput } from './helpers.js';

const manifest = testbedManifest();

/** Tools whose own version output is the pinned version. */
const EXACT_VERSION_TOOLS = [
  'opengrep',
  'bandit',
  'checkov',
  'trivy',
  'grype',
  'betterleaks',
  'trufflehog',
  'promptfoo',
  'owasp-dependency-check',
];

/**
 * Tools that cannot find anything without a model endpoint, but must be
 * present. llm-guard is here as a record only: 0.3.x installs no console
 * script, so it is checked through its package metadata below.
 */
const MODEL_TOOLS = ['garak', 'deepteam'];

const MAX_DB_AGE_DAYS = Number(process.env['ARNIKO_TESTBED_MAX_DB_AGE_DAYS'] ?? 120);

/**
 * Whether this run has vulnerability data at all: baked into the image, or
 * written into a refreshed volume behind a slim image. The build flag alone
 * would skip a volume the refresh populated.
 */
const HAS_DATABASES =
  manifest?.databases?.['trivy']?.baked === true || manifest?.databases?.['grype']?.baked === true;

// Skipped, loudly by name, outside the testbed image: there is no manifest to
// check against. scripts/e2e.sh is what provides one.
describe.skipIf(!IN_TESTBED)('testbed toolchain', () => {
  it('is the testbed image, not a bare checkout', () => {
    expect(
      manifest,
      'ARNIKO_TESTBED_MANIFEST is missing: this suite is meant to run inside the testbed image (scripts/e2e.sh)',
    ).not.toBeNull();
    expect(manifest?.image).toBe('arniko-testbed');
  });

  it('installs every pinned scanner, and no pinned scanner is missing from PATH', () => {
    expect(manifest, 'no manifest').not.toBeNull();
    const pinned = (manifest?.tools ?? []).map((tool) => tool.binary);
    const required = [...pinned, ...(manifest?.build.llm_scanners ? MODEL_TOOLS : [])];
    expect(pinned.length).toBeGreaterThanOrEqual(manifest?.build.llm_scanners ? 13 : 10);

    const missing = missingBinaries(required);
    expect(missing, `scanner binaries missing from PATH: ${missing.join(', ')}`).toEqual([]);
  });

  it('runs each scanner and reads the pinned version back out of its output', () => {
    expect(manifest, 'no manifest').not.toBeNull();
    for (const name of EXACT_VERSION_TOOLS) {
      const tool = manifest?.tools.find((entry) => entry.name === name);
      expect(tool, `${name} is not in the manifest`).toBeDefined();
      const args = (tool?.version_args as string[] | undefined) ?? ['--version'];
      const { output, status } = versionOutput(tool?.binary ?? name, args);
      expect(status, `${tool?.binary ?? name} ${args.join(' ')} exited ${status}: ${output.slice(0, 400)}`).toBe(0);
      expect(
        output,
        `${name} reports "${output.trim().split('\n')[0]}", which does not contain the pinned ${tool?.pin}`,
      ).toContain(String(tool?.pin));
    }
  }, 120_000);

  it.skipIf(manifest?.build.llm_scanners === false)('records the model-backed scanners at their pins, llm-guard included', () => {
    expect(manifest, 'no manifest').not.toBeNull();
    for (const name of ['garak', 'deepteam', 'llm-guard']) {
      const tool = manifest?.tools.find((entry) => entry.name === name);
      expect(tool, `${name} is not in the manifest`).toBeDefined();
      expect(tool?.reported, `${name} was recorded without a version`).toBe(tool?.pin);
    }
  });

  it('records the node and pnpm the image was built with', () => {
    expect(manifest?.node.reported).toBe(`v${manifest?.node.pin}`);
    expect(manifest?.pnpm.reported).toBe(manifest?.pnpm.pin);
  });

  it.skipIf(!HAS_DATABASES)(
    'carries the baked vulnerability databases, each with a date',
    () => {
    expect(manifest, 'no manifest').not.toBeNull();
    for (const name of ['trivy', 'grype']) {
      const database = manifest?.databases[name];
      expect(database?.baked, `the ${name} database is not baked into the image`).toBe(true);
      expect(database?.updated_at, `the ${name} database has no recorded build date`).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    }
  });

  it.skipIf(!HAS_DATABASES)(
    'says how stale the vulnerability data is, and fails when it is too stale',
    () => {
    expect(manifest, 'no manifest').not.toBeNull();
    const builtAt = new Date(String(manifest?.built_at));
    for (const name of ['trivy', 'grype']) {
      const updatedAt = new Date(String(manifest?.databases[name]?.updated_at));
      expect(Number.isNaN(updatedAt.getTime()), `${name} database date is not a date`).toBe(false);
      const ageDays = (builtAt.getTime() - updatedAt.getTime()) / 86_400_000;
      expect(
        ageDays,
        `the ${name} database was built ${ageDays.toFixed(0)} days before the image, older than the ${MAX_DB_AGE_DAYS}-day bound; run scripts/e2e.sh --refresh-dbs`,
      ).toBeLessThan(MAX_DB_AGE_DAYS);
    }
  });

  it('turns runtime database updates off, so a scan reads what was baked', () => {
    expect(process.env['TRIVY_SKIP_DB_UPDATE'], 'TRIVY_SKIP_DB_UPDATE is not set: a scan would try the network').toBe('true');
    expect(process.env['GRYPE_DB_AUTO_UPDATE'], 'GRYPE_DB_AUTO_UPDATE is not set: a scan would try the network').toBe('false');
  });

  it('leaves out the four tools that cannot be redistributed, and says why', () => {
    expect(manifest?.excluded).toEqual(
      expect.objectContaining({
        codeql: expect.stringContaining('proprietary'),
        snyk: expect.stringContaining('commercial'),
        socket: expect.stringContaining('commercial'),
        falco: expect.stringContaining('kernel'),
      }),
    );
    for (const name of ['codeql', 'snyk', 'socket', 'falco']) {
      expect(hasBinary(name), `${name} is on PATH but must not be redistributed in this image`).toBe(false);
    }
  });
});
