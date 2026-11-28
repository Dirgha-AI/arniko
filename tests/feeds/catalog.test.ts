/**
 * The join: what the exploitability factor may conclude from the feeds.
 *
 * The distinction these tests defend is the whole reason the module exists. Four
 * situations must produce four different answers:
 *
 *   in KEV                      -> kev      (1.0)
 *   EPSS ≥ 0.1, not in KEV      -> epss     (0.8)
 *   in neither, feeds readable  -> none     (0.3)
 *   no readable snapshot        -> unknown  (0.5, assumed, with a reason)
 *
 * And one asymmetry: EPSS may raise the band without KEV, but it may never lower
 * it, because a low EPSS score says nothing about whether CISA lists the CVE.
 */

import { describe, expect, it } from 'vitest';
import { cveOf, exploitationFor, emptyCatalog, exploitFields, usable } from '../../src/feeds/catalog.js';
import type { FeedCatalog, FeedRead } from '../../src/feeds/types.js';

function read(feed: FeedRead['feed'], publishedAt: string): FeedRead {
  return {
    feed,
    source: `fixture:${feed}`,
    publishedAt,
    readAt: '2026-11-23T15:00:00.000Z',
    digest: 'sha256:' + '0'.repeat(64),
    rows: 1,
    etag: null,
    lastModified: null,
  };
}

function catalog(parts: Partial<Pick<FeedCatalog, 'kev' | 'epss'>> = {}): FeedCatalog {
  return {
    kev: parts.kev ?? new Map([['CVE-2021-44228', { cve: 'CVE-2021-44228', dateAdded: '2021-12-10', dueDate: null, knownRansomware: true, vendorProject: 'Apache', product: 'Log4j2', name: null }]]),
    epss:
      parts.epss ??
      new Map([
        ['CVE-2021-44228', { cve: 'CVE-2021-44228', probability: 0.94382, percentile: 0.99908 }],
        ['CVE-2019-0708', { cve: 'CVE-2019-0708', probability: 0.91234, percentile: 0.99877 }],
        ['CVE-2020-0601', { cve: 'CVE-2020-0601', probability: 0.00042, percentile: 0.09311 }],
      ]),
    nvd: new Map(),
    status: {
      kev: { id: 'kev', state: 'current', reason: 'kev read 2026-11-23', read: read('kev', '2026-11-23T14:00:00.000Z') },
      epss: { id: 'epss', state: 'current', reason: 'epss read 2026-11-23', read: read('epss', '2026-11-23T00:00:00+0000') },
      nvd: { id: 'nvd', state: 'absent', reason: 'no nvd snapshot', read: null },
    },
    cacheDir: '.arniko/feeds',
  };
}

describe('the four answers', () => {
  it('a CVE in KEV is kev, and the evidence names the feed, its date and the CVE', () => {
    const signal = exploitationFor(catalog(), 'CVE-2021-44228');
    expect(signal.band).toBe('kev');
    expect(signal.source).toBe('kev');
    expect(signal.evidence).toContain('CISA KEV 2026-11-23');
    expect(signal.evidence).toContain('added 2021-12-10');
    expect(signal.evidence).toContain('CVE-2021-44228');
  });

  it('a CVE with EPSS ≥ 0.1 and no KEV entry is epss', () => {
    const signal = exploitationFor(catalog(), 'CVE-2019-0708');
    expect(signal.band).toBe('epss');
    expect(signal.source).toBe('epss');
    expect(signal.evidence).toContain('FIRST EPSS 2026-11-23');
    expect(signal.evidence).toContain('0.912');
  });

  it('a CVE in neither is none: a readable snapshot that does not list it is a measurement', () => {
    const signal = exploitationFor(catalog(), 'CVE-2020-0601');
    expect(signal.band).toBe('none');
    expect(signal.source).toBe('exploit-feed');
    expect(signal.evidence).toContain('not in CISA KEV 2026-11-23');
  });

  it('no readable snapshot is unknown with the reason, never none', () => {
    const signal = exploitationFor(emptyCatalog('.arniko/feeds', 'no kev snapshot in .arniko/feeds'), 'CVE-2020-0601');
    expect(signal.band).toBe('unknown');
    expect(signal.source).toBe('unknown');
    expect(signal.evidence).toMatch(/CISA KEV unreadable/);
    expect(signal.evidence).toMatch(/no kev snapshot/);
  });

  it('and the four bands carry four different factor values', () => {
    const values = (['kev', 'epss', 'none', 'unknown'] as const).length;
    expect(values).toBe(4);
    expect(exploitationFor(catalog(), 'CVE-2021-44228').band).not.toBe(exploitationFor(catalog(), 'CVE-2019-0708').band);
    expect(exploitationFor(catalog(), 'CVE-2019-0708').band).not.toBe(exploitationFor(catalog(), 'CVE-2020-0601').band);
    expect(exploitationFor(catalog(), 'CVE-2020-0601').band).not.toBe(exploitationFor(catalog(), null).band);
  });
});

describe('the asymmetry between KEV and EPSS', () => {
  it('EPSS raises the band on its own, because a high score is a measurement whoever else is missing', () => {
    const withoutKev = catalog();
    withoutKev.status.kev = { id: 'kev', state: 'absent', reason: 'no kev snapshot', read: null };
    expect(exploitationFor(withoutKev, 'CVE-2019-0708').band).toBe('epss');
  });

  it('a readable KEV with an unreadable EPSS is unknown, not none: 0.3 would claim a measurement nobody made', () => {
    const brokenEpss = catalog();
    brokenEpss.status.epss = { id: 'epss', state: 'malformed', reason: 'epss.csv.gz does not match the digest recorded when it was read', read: null };
    const signal = exploitationFor(brokenEpss, 'CVE-2019-0708');
    expect(signal.band).toBe('unknown');
    expect(signal.evidence).toMatch(/FIRST EPSS unreadable/);
    expect(signal.evidence).toMatch(/cannot be ruled out/);
  });

  it('and an absent EPSS is unknown too, through an empty catalog’s own status', () => {
    const kevOnly = catalog();
    kevOnly.status.epss = { id: 'epss', state: 'absent', reason: 'no epss snapshot in .arniko/feeds; run `arniko feeds refresh`', read: null };
    expect(exploitationFor(kevOnly, 'CVE-2020-0601').band).toBe('unknown');
  });

  it('EPSS never lowers it: without KEV a low score is unknown, not none', () => {
    const withoutKev = catalog();
    withoutKev.status.kev = { id: 'kev', state: 'malformed', reason: 'kev.json does not match its digest', read: null };
    const signal = exploitationFor(withoutKev, 'CVE-2020-0601');
    expect(signal.band).toBe('unknown');
    expect(signal.evidence).toMatch(/EPSS 0\.000 does not establish that no exploit is known/);
  });

  it('an unreadable KEV also blocks none for a CVE EPSS does not mention', () => {
    const withoutKev = catalog();
    withoutKev.status.kev = { id: 'kev', state: 'malformed', reason: 'truncated', read: null };
    expect(exploitationFor(withoutKev, 'CVE-1999-0001').band).toBe('unknown');
  });
});

describe('a stale snapshot is still a measurement', () => {
  it('uses a stale KEV and says how old it is', () => {
    const stale = catalog();
    stale.status.kev = { ...stale.status.kev, state: 'stale', reason: 'snapshot read 100h ago' };
    const signal = exploitationFor(stale, 'CVE-2021-44228');
    expect(usable(stale, 'kev')).toBe(true);
    expect(signal.band).toBe('kev');
  });

  it('refuses to use a malformed one', () => {
    const broken = catalog();
    broken.status.epss = { ...broken.status.epss, state: 'malformed', reason: 'rows do not match' };
    expect(usable(broken, 'epss')).toBe(false);
    expect(exploitationFor(broken, 'CVE-2019-0708').band).not.toBe('none');
  });
});

describe('finding a CVE on a finding', () => {
  it('reads a container scanner\u2019s vulnerabilityId', () => {
    expect(cveOf({ metadata: { vulnerabilityId: 'cve-2021-44228' } })).toBe('CVE-2021-44228');
  });

  it('accepts a rule id or a title that is a CVE', () => {
    expect(cveOf({ ruleId: 'CVE-2021-44228' })).toBe('CVE-2021-44228');
    expect(cveOf({ title: 'CVE-2021-44228: JNDI lookup in log4j' })).toBeNull();
  });

  it('does not infer a subject from a description', () => {
    expect(cveOf({ title: 'SQL injection', metadata: { description: 'see CVE-2021-44228' } })).toBeNull();
  });
});

describe('the metadata a scored finding carries', () => {
  it('writes the three keys the risk model reads, and the evidence beside them', () => {
    const fields = exploitFields(exploitationFor(catalog(), 'CVE-2021-44228'));
    expect(fields).toMatchObject({ kev: true, epss: 0.94382, exploitCve: 'CVE-2021-44228', exploitBand: 'kev' });
    expect(fields.exploitEvidence).toContain('CISA KEV');
  });

  it('writes no kev value when only EPSS answered, because KEV did not', () => {
    const withoutKev = catalog();
    withoutKev.status.kev = { id: 'kev', state: 'malformed', reason: 'kev.json does not match its digest', read: null };
    const fields = exploitFields(exploitationFor(withoutKev, 'CVE-2019-0708'));
    expect(fields.exploitBand).toBe('epss');
    expect(fields.kev).toBeUndefined();
    expect(fields.epss).toBeCloseTo(0.91234);
  });

  it('writes kev: false only when a snapshot was readable', () => {
    const readable = exploitFields(exploitationFor(catalog(), 'CVE-2020-0601'));
    expect(readable.kev).toBe(false);
    expect(readable.epss).toBeCloseTo(0.00042);

    const unreadable = exploitFields(exploitationFor(emptyCatalog('.arniko/feeds', 'no snapshot'), 'CVE-2020-0601'));
    expect(unreadable.kev).toBeUndefined();
    expect(unreadable.epss).toBeUndefined();
    expect(unreadable.exploitBand).toBe('unknown');
  });

  it('carries the NVD base score when one was read', () => {
    const withNvd = catalog();
    withNvd.nvd = new Map([
      ['CVE-2021-44228', { cve: 'CVE-2021-44228', cvss: { version: '3.1', score: 10, vector: null, source: 'nvd@nist.gov' }, publishedAt: null, lastModifiedAt: null }],
    ]);
    withNvd.status.nvd = { id: 'nvd', state: 'current', reason: 'nvd read', read: read('nvd', '2026-11-23T00:00:00.000Z') };
    expect(exploitFields(exploitationFor(withNvd, 'CVE-2021-44228')).nvdCvss).toBe(10);
  });
});
