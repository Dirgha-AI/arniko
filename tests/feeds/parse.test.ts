/**
 * The three feed parsers, and what each refuses.
 *
 * The refusals are the point. A parser that shrugs at a truncated body or an empty
 * catalogue turns "the feed did not answer" into "no CVE is exploited", which is
 * the false-clean class this repository has already shipped three times. These
 * tests fail if any of those shrugs come back.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { FeedFormatError } from '../../src/feeds/types.js';
import { parseEpss, parseKev, parseNvd } from '../../src/feeds/parse.js';

const FIXTURES = join(import.meta.dirname, '..', 'fixtures', 'feeds');
const kevText = readFileSync(join(FIXTURES, 'kev.json'), 'utf8');
const epssGz = readFileSync(join(FIXTURES, 'epss.csv.gz'));
const nvdText = readFileSync(join(FIXTURES, 'nvd', 'CVE-2021-44228.json'), 'utf8');

describe('CISA KEV', () => {
  it('parses the catalogue with its own release date', () => {
    const { entries, publishedAt } = parseKev(kevText);
    expect(entries.size).toBe(3);
    expect(publishedAt).toBe('2026-11-23T14:00:00.000Z');
    expect(entries.get('CVE-2021-44228')).toMatchObject({
      cve: 'CVE-2021-44228',
      dateAdded: '2021-12-10',
      knownRansomware: true,
    });
    expect(entries.get('CVE-2023-44487')?.knownRansomware).toBe(false);
  });

  it('refuses an empty catalogue rather than reading it as "nothing is exploited"', () => {
    const empty = JSON.stringify({ count: 0, vulnerabilities: [] });
    expect(() => parseKev(empty)).toThrow(FeedFormatError);
    expect(() => parseKev(empty)).toThrow(/nothing is exploited/);
  });

  it('refuses a catalogue whose declared count disagrees with what it carries', () => {
    const body = JSON.parse(kevText) as { count: number };
    body.count = 99;
    expect(() => parseKev(JSON.stringify(body))).toThrow(/declares 99/);
  });

  it('refuses a body that is not JSON, naming the feed', () => {
    expect(() => parseKev('<html>we are down for maintenance</html>')).toThrow(FeedFormatError);
    expect(() => parseKev('{"vulnerabilities": {}}')).toThrow(/no `vulnerabilities` array/);
  });
});

describe('FIRST EPSS', () => {
  it('parses the published gzip and reads the score date from its own header', () => {
    const { entries, publishedAt } = parseEpss(epssGz);
    expect(entries.size).toBe(4);
    expect(publishedAt).toBe('2026-11-23T00:00:00+0000');
    expect(entries.get('CVE-2021-44228')).toMatchObject({ probability: 0.94382, percentile: 0.99908 });
  });

  it('parses the same rows uncompressed, so a hand-written fixture is a fixture of the real parser', () => {
    const plain = Buffer.from('#model_version:v1,score_date:2026-11-23T00:00:00+0000\n#,cve,epss,percentile\n1,CVE-2021-44228,0.94,0.99\n');
    expect(parseEpss(plain).entries.get('CVE-2021-44228')?.probability).toBe(0.94);
  });

  it('refuses a body with no header, a broken row, or an epss that is not a probability', () => {
    expect(() => parseEpss(Buffer.from(''))).toThrow(/no header row/);
    expect(() => parseEpss(Buffer.from('cve,epss,percentile\nnot-a-cve,0.5,0.9\n'))).toThrow(/not a CVE/);
    expect(() => parseEpss(Buffer.from('cve,epss,percentile\nCVE-2020-0601,9.4,0.9\n'))).toThrow(/not a probability/);
    expect(() => parseEpss(Buffer.from('cve,epss,percentile\nCVE-2020-0601,0.4,99\n'))).toThrow(/outside 0–1/);
  });

  it('refuses a header with no rows, which would read as "no CVE has a score"', () => {
    expect(() => parseEpss(Buffer.from('#score_date:2026-11-23T00:00:00+0000\n#,cve,epss,percentile\n'))).toThrow(
      /no score rows/
    );
  });

  it('refuses a gzip that decompresses to nonsense', () => {
    expect(() => parseEpss(gzipSync(Buffer.from('not a csv at all\n')))).toThrow(FeedFormatError);
  });
});

describe('NVD 2.0', () => {
  it('takes the highest base score across the roots NVD carries, and names the version', () => {
    const entries = parseNvd(nvdText);
    const entry = entries.get('CVE-2021-44228');
    expect(entry?.cvss).toMatchObject({ version: '3.1', score: 10, source: 'nvd@nist.gov' });
    expect(entry?.publishedAt).toBe('2021-12-10T10:15:09.143');
  });

  it('leaves cvss null when NVD carries no metric, rather than inventing one', () => {
    const body = JSON.parse(nvdText) as { vulnerabilities: Array<{ cve: { metrics: unknown } }> };
    (body.vulnerabilities[0] as { cve: { metrics: unknown } }).cve.metrics = {};
    const entry = parseNvd(JSON.stringify(body)).get('CVE-2021-44228');
    expect(entry?.cvss).toBeNull();
  });

  it('refuses a response with no vulnerabilities array', () => {
    expect(() => parseNvd('{"totalResults":0}')).toThrow(/no `vulnerabilities` array/);
  });
});
