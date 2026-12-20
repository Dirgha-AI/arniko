/**
 * Secrets: the planted credentials have to come back from the real detectors.
 *
 * Neither scanner is allowed to consult a network service. betterleaks works
 * from its built-in rules and reports the AWS secret; trufflehog reports the Slack
 * token as unverified, which is the honest answer for a credential no service
 * can confirm, and it must still be reported.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { BetterLeaksScanner } from '../../src/scanners/betterleaks.js';
import { TruffleHogScanner } from '../../src/scanners/trufflehog.js';
import { copyFixture, hasBinary } from './helpers.js';

const KEY_FILE = 'config.ts';
// Line 4 is the AWS secret access key, line 5 the Slack bot token.
const AWS_SECRET_LINE = 4;
const SLACK_TOKEN_LINE = 5;
// The Slack token, as fragments. No fragment alone is a credential-shaped
// string, and the contiguous token exists only at runtime in the disposable
// copy below — never in a committed file, where GitHub push protection
// (GH013) blocks even this fabricated value.
const SLACK_TOKEN_FRAGMENTS = ['xoxb-', '2847291038-', '2847291038-', 'Kd7Lm2Qp9Rt4Vw8Xy3Za'];

describe('planted credentials, through the real secrets scanners', () => {
  it.skipIf(!hasBinary('betterleaks'))(
    'betterleaks reports the planted AWS secret at the line it is written on',
    async () => {
      const fixture = copyFixture('secrets');
      try {
        const result = await new BetterLeaksScanner({}).run({ type: 'codebase', identifier: fixture.path });

        expect(result.status, `betterleaks status: ${JSON.stringify(result)}`).toBe('completed');
        const finding = result.findings.find(
          (entry) => entry.location?.file?.endsWith(KEY_FILE) && entry.location?.line === AWS_SECRET_LINE,
        );
        expect(
          finding,
          `betterleaks found nothing at ${KEY_FILE}:${AWS_SECRET_LINE}; findings were: ${JSON.stringify(
            result.findings.map((f) => [f.ruleId, f.location]),
          )}`,
        ).toBeDefined();
        // Adapters record the scanner's rule id at the top level or in
        // metadata; the orchestrator reads either, and so does this.
        expect(
          finding?.ruleId ?? (finding?.metadata?.['ruleId'] as string | undefined),
          'betterleaks should name the rule that fired',
        ).toBeTruthy();
        expect(finding?.tool).toBe('betterleaks');
        // The reason to run Betterleaks instead of its predecessor: each hit
        // carries the confidence it was graded at.
        expect(finding?.metadata?.['confidence'], 'the finding carries no confidence').toBeTruthy();
      } finally {
        fixture.cleanup();
      }
    },
    90_000,
  );

  it.skipIf(!hasBinary('trufflehog'))(
    'trufflehog reports the planted Slack token, unverified, instead of calling the tree clean',
    async () => {
      // copyFixture already mkdtemp+copies the fixture into os.tmpdir(), so
      // this only rewrites the copy: trufflehog scans raw text, and the
      // committed fixture's split token never exists contiguously in it.
      // Join the fragments in place, on the same line the test asserts.
      const fixture = copyFixture('secrets');
      try {
        const keyFile = join(fixture.path, KEY_FILE);
        const original = readFileSync(keyFile, 'utf8');
        const eol = original.includes('\r\n') ? '\r\n' : '\n';
        const lines = original.split(/\r?\n/);
        expect(
          lines[SLACK_TOKEN_LINE - 1],
          `expected the Slack token on line ${SLACK_TOKEN_LINE} of the copied fixture`,
        ).toContain('SLACK_BOT_TOKEN');
        lines[SLACK_TOKEN_LINE - 1] = `export const SLACK_BOT_TOKEN = '${SLACK_TOKEN_FRAGMENTS.join('')}';`;
        writeFileSync(keyFile, lines.join(eol));

        const result = await new TruffleHogScanner({}).run({ type: 'codebase', identifier: fixture.path });

        expect(result.status, `trufflehog status: ${JSON.stringify(result)}`).toBe('completed');
        const slack = result.findings.filter((entry) => /slack/i.test(`${entry.title} ${entry.ruleId ?? ''} ${entry.description}`));
        expect(
          slack.length,
          `trufflehog reported no Slack finding; findings were: ${JSON.stringify(result.findings.map((f) => [f.title, f.location]))}`,
        ).toBeGreaterThan(0);
        expect(slack[0]?.location?.line).toBe(SLACK_TOKEN_LINE);
        // A detector that verified nothing must not claim a live credential.
        expect(result.metadata?.['verifiedCount']).toBe(0);
        expect(result.metadata?.['unverifiedCount']).toBeGreaterThan(0);
      } finally {
        fixture.cleanup();
      }
    },
    90_000,
  );
});
