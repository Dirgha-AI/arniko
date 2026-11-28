/**
 * Unwrapping encoded values.
 *
 * Each test names the defect it would catch. Four of them matter more than the
 * rest: a value that is only present once decoded must be found (the miss), a
 * well-formed blob with nothing in it must stay silent (the false positive), a
 * decode that cannot reproduce its own input must not be attempted (the invented
 * payload), and a finding must say which encodings it unwrapped, so a reader can
 * rebuild the value from the file instead of trusting the tool.
 */

import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { decodeCandidates, describeDecode, isText } from '../../src/secrets/decode.js';
import { detectText } from '../../src/secrets/detect.js';
import { loadSecretPack } from '../../src/secrets/pack.js';
import { SecretsScanner } from '../../src/secrets/index.js';

const pack = loadSecretPack();

const KEY_ID = 'AKIA' + 'Q7XZ2M4PNB6TLK3D';
const SECRET_KEY = 'vJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK';
const PAIR = `AWS_ACCESS_KEY_ID=${KEY_ID}\nAWS_SECRET_ACCESS_KEY=${SECRET_KEY}\n`;
const STRIPE = 'sk_live_' + '51H8xQ2LpQwErTyUiOpAsDfGh';
const PEM = [
  '-----BEGIN RSA PRIVATE KEY-----',
  'MIIEowIBAAKCAQEAvJ9kQ2mX7pLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqK',
  '-----END RSA PRIVATE KEY-----',
].join('\n');

function base64(value: string): string {
  return Buffer.from(value, 'utf8').toString('base64');
}

function findingsOf(text: string, file = '.env'): ReturnType<typeof detectText> {
  return detectText(text, file, pack).filter((entry) => entry.suppressed === null);
}

describe('the decoder reads the encodings it claims', () => {
  it('reads a value wrapped in base64 once', () => {
    const found = findingsOf(`ENV_BLOB='${base64(PAIR)}'\n`, '.env.ci');
    const aws = found.find((entry) => entry.match.rule.id === 'arniko.secret.aws-access-key-id');
    expect(aws).toBeDefined();
    expect(aws?.decoded?.map((step) => step.encoding)).toEqual(['base64']);
    // The location is the encoded form's own line, because that is the line a
    // reader has to open to delete it.
    expect(aws?.match.line).toBe(1);
    expect(aws?.match.column).toBeGreaterThan(1);
  });

  it('records both steps when a value is wrapped twice', () => {
    const twice = base64(base64(PAIR));
    const found = findingsOf(`DATA='${twice}'\n`, '.env.ci');
    const aws = found.find((entry) => entry.match.rule.id === 'arniko.secret.aws-access-key-id');
    expect(aws?.decoded?.map((step) => step.encoding)).toEqual(['base64', 'base64']);
    expect(aws?.decoded?.map((step) => step.length)).toEqual([twice.length, base64(PAIR).length]);
  });

  it('reads a percent-encoded private key as a url encoding', () => {
    const found = findingsOf(`PEM_QUERY=${encodeURIComponent(PEM)}\n`, 'deploy.sh');
    const key = found.find((entry) => entry.match.rule.id === 'arniko.secret.private-key-block');
    expect(key).toBeDefined();
    expect(key?.decoded?.map((step) => step.encoding)).toEqual(['url']);
  });

  it('pairs a plain key id with a hex-encoded secret beside it', () => {
    // Half a pair in each form, which is how a value migrated into a blob looks:
    // the id stays in the file and the secret moves into an encoded variable.
    // Pairing the two forms separately would report the id as an unmatched shape
    // and lose the secret, which is the credential.
    const encoded = Buffer.from(`AWS_SECRET_ACCESS_KEY=${SECRET_KEY}\n`, 'utf8').toString('hex');
    const text = `AWS_ACCESS_KEY_ID=${KEY_ID}\nLEGACY_CREDENTIALS=${encoded}\n`;
    const found = findingsOf(text, '.env');
    const aws = found.find((entry) => entry.match.rule.id === 'arniko.secret.aws-access-key-id');
    expect(aws).toBeDefined();
    expect(aws?.decoded?.map((step) => step.encoding)).toEqual(['hex']);
    expect(aws?.decodedRuleId).toBe('arniko.secret.aws-secret-access-key');
  });

  it('reads a Kubernetes Secret data field', () => {
    const manifest = [
      'apiVersion: v1',
      'kind: Secret',
      'metadata:',
      '  name: billing',
      'data:',
      `  STRIPE_KEY: ${base64(STRIPE)}`,
    ].join('\n');
    const found = findingsOf(manifest, 'k8s/secret.yaml');
    const stripe = found.find((entry) => entry.match.rule.id === 'arniko.secret.stripe-secret-key');
    expect(stripe).toBeDefined();
    expect(stripe?.match.line).toBe(6);
  });

  it('names one encoding, and a chain of them, in words', () => {
    expect(describeDecode([{ encoding: 'base64', length: 40 }])).toBe('base64-encoded');
    expect(
      describeDecode([
        { encoding: 'base64', length: 40 },
        { encoding: 'url', length: 30 },
      ])
    ).toBe('encoded as base64 then url');
  });
});

describe('the decoder refuses what it cannot reproduce', () => {
  it('does not decode a run whose trailing bits are not canonical', () => {
    // Seventeen base64 characters cannot encode whole bytes, so re-encoding any
    // decode of them produces different text. The value is not base64.
    expect(decodeCandidates('Q'.repeat(17), { encodings: ['base64'] })).toHaveLength(0);
  });

  it('does not decode a base64-shaped run that decodes to binary', () => {
    const bytes = Buffer.from([0x00, 0x01, 0x02, 0xff, 0xfe, 0x00, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15]);
    expect(isText(bytes)).toBe(false);
    expect(decodeCandidates(bytes.toString('base64'), { encodings: ['base64'] })).toHaveLength(0);
  });

  it('reports nothing for a blob with no credential in it', () => {
    // The rule this test protects: a decode that matches nothing reports nothing.
    // A well-formed blob is not a finding, and this pack does not report maybes.
    const harmless = base64('{"note":"the deployment notes are in the wiki","owner":"platform"}');
    const candidates = decodeCandidates(`NOTES='${harmless}'`, { encodings: ['base64'] });
    expect(candidates).toHaveLength(1);
    expect(findingsOf(`NOTES='${harmless}'\n`, 'README.env')).toHaveLength(0);
  });

  it('reports nothing when the wrap is deeper than the policy reads', () => {
    const thrice = base64(base64(base64(PAIR)));
    // The pack's maxDepth is two, so the third wrap is not followed and the
    // intermediate base64 text matches no rule.
    expect(pack.decode?.maxDepth).toBe(2);
    expect(findingsOf(`DEEP='${thrice}'\n`, '.env.ci')).toHaveLength(0);
  });

  it('is switched off for a single-file target too', async () => {
    // One code path used to drop the option, so the same file reported a finding
    // and `decode: 'off'` in one result.
    const encoded = base64(PAIR);
    const file = join(writeEncodedFile(encoded), '.env.ci');
    const result = await new SecretsScanner({ decode: false }).run({ type: 'codebase', identifier: file });
    expect(result.findings).toHaveLength(0);
    expect(result.metadata?.['decode']).toBe('off');
    const on = await new SecretsScanner().run({ type: 'codebase', identifier: file });
    expect(on.findings).toHaveLength(1);
  });

  it('is switched off by the caller when the pack would decode', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-decode-'));
    writeFileSync(join(directory, '.env.ci'), `ENV_BLOB='${base64(PAIR)}'\n`);
    const enabled = new SecretsScanner();
    const disabled = new SecretsScanner({ decode: false });
    return Promise.all([
      enabled.run({ type: 'codebase', identifier: directory }),
      disabled.run({ type: 'codebase', identifier: directory }),
    ]).then(([on, off]) => {
      expect(on.findings).toHaveLength(1);
      expect(on.metadata?.['decodedFindings']).toBe(1);
      expect(off.findings).toHaveLength(0);
      expect(off.metadata?.['decode']).toBe('off');
    });
  });
});

describe('a decoded finding says how it was encoded', () => {
  it('carries the chain, the encoded length and the encoded rule id', async () => {
    const encoded = base64(PAIR);
    const result = await new SecretsScanner().run({
      type: 'codebase',
      identifier: writeEncodedFile(encoded),
    });
    const [finding] = result.findings;
    expect(finding?.metadata?.['encodedAs']).toBe('base64');
    expect(finding?.metadata?.['decodeSteps']).toEqual(['base64']);
    expect(finding?.metadata?.['encodedLength']).toBe(encoded.length);
    expect(finding?.description).toContain('base64-encoded');
    // The credential itself never reaches the report, decoded or not.
    expect(finding?.evidence).not.toContain(SECRET_KEY);
    expect(finding?.evidence).not.toContain(KEY_ID);
  });
});

function writeFileWith(line: string): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-decode-two-'));
  writeFileSync(join(directory, 'vars.txt'), line);
  return directory;
}

function writeEncodedFile(encoded: string): string {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-decode-report-'));
  writeFileSync(join(directory, '.env.ci'), `ENV_BLOB='${encoded}'\n`);
  return directory;
}

describe('two decoded values in one place stay two findings', () => {
  it('gives each one its own id', async () => {
    // One base64 blob holding two key pairs used to produce one id twice, which
    // merges two credentials in anything keyed on the id: a baseline, a
    // suppression, an editor overlay.
    const other = 'AKIA' + '7QPX4RTZ9NBLH2VD\nAWS_SECRET_ACCESS_KEY=9dQ2mXpLr4TsW8yBn6HcD3fGa1ZeU0iRo5PqKmXv';
    const line = `A='${base64(PAIR)}' B='${base64(`AWS_ACCESS_KEY_ID=${other}`)}'\n`;
    const result = await new SecretsScanner().run({ type: 'codebase', identifier: writeFileWith(line) });
    const ids = result.findings.map((finding) => finding.id);
    expect(ids.length).toBeGreaterThan(1);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('the benchmark corpus holds the false positive still', () => {
  it('reports nothing from the base64 payload case in benchmark/corpus', () => {
    // `benchmark/corpus/secrets/base64-payload-codec` is a negative case: a long
    // encoded JSON payload that authenticates nothing. The decoder must not turn
    // it into a finding, or the corpus case regresses from the inside.
    const path = join(__dirname, '../../benchmark/corpus/secrets/base64-payload-codec/negative/src/wire/codec.ts');
    const text = readFileSync(path, 'utf8');
    const decoded = findingsOf(text, 'src/wire/codec.ts').filter((entry) => entry.decoded !== undefined);
    expect(decoded).toHaveLength(0);
  });
});
