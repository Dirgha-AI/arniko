/**
 * A container image, scanned by the real trivy, through the real CLI.
 *
 * Everything here needs three things a unit test cannot fake: the trivy binary,
 * a vulnerability database it can read, and an image to read. The testbed image
 * has the first two and not the third, so the image is named by
 * `ARNIKO_TEST_IMAGE` — `docker pull alpine:3.19` and set it. Without it these
 * tests skip rather than pass, and `tests/scanners/trivy-image.test.ts` covers
 * the same behaviour from captures that do not need any of the three.
 *
 * The assertions are about what the run was allowed to claim, not about which
 * CVEs a distribution carried on the day: a reachable image either completes with
 * its digest recorded, or fails with a reason, and a tag that cannot exist always
 * fails.
 */
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { hasBinary, runCli } from './helpers.js';

const IMAGE = process.env['ARNIKO_TEST_IMAGE'] ?? '';
// The database record trivy writes beside its database, in the same place the
// adapter reads it: the testbed bakes it, and a workstation has it after one
// `trivy image --download-db-only`.
const CACHE = process.env['TRIVY_CACHE_DIR'] ?? join(homedir(), '.cache', 'trivy');
const READY = hasBinary('trivy') && existsSync(join(CACHE, 'db', 'metadata.json')) && IMAGE.length > 0;

describe('arniko scan --image, against a real image', () => {
  it.skipIf(!READY)(
    'scans the image, records the digest, and says what it did not inspect',
    () => {
      const run = runCli(['scan', '--image', IMAGE, '--format', 'json'], { timeoutMs: 600_000 });
      const plain = run.stderr.replace(/\u001b\[[0-9;]*m/g, '');

      const document = JSON.parse(run.stdout) as {
        scan: { status: string; target: { kind: string; value: string; digest: string | null }; error: string | null };
        findings: Array<{ location: { file: string } | null; scanner: string }>;
      };

      expect(document.scan.target.kind, plain).toBe('image');
      expect(document.scan.target.value).toBe(IMAGE);
      // A completed scan names the digest and the database it used. A failed one
      // is only allowed to have failed for the one reason a reachable image can
      // give: there was nothing in it to inspect.
      if (document.scan.status === 'completed') {
        expect(document.scan.target.digest, plain).toMatch(/^sha256:[0-9a-f]{64}$/);
        expect(plain).toMatch(/Advisory database: trivy-db/);
        expect(document.findings.every((finding) => finding.scanner === 'trivy')).toBe(true);
      } else {
        expect(document.scan.error, plain).toMatch(/inspected no packages/);
        expect(run.status).toBe(1);
      }
      console.log(plain.split('\n').filter((line) => /Image:|Advisory|Covered|Not inspected|findings in the analysed|Coverage/.test(line)).join('\n'));
    },
    600_000,
  );

  it.skipIf(!READY)(
    'fails on a reference that cannot exist instead of reporting an empty image',
    () => {
      const run = runCli(['scan', '--image', 'alpine:0.0-does-not-exist-arniko'], { timeoutMs: 600_000 });

      const output = run.stdout + run.stderr;
      expect(run.status).toBe(1);
      expect(output).toMatch(/Scan did not run/);
      expect(output).toMatch(/MANIFEST_UNKNOWN|manifest unknown|not found/);
      expect(output).not.toMatch(/No findings detected/i);
    },
    600_000,
  );
});
