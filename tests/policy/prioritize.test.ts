/**
 * Prioritization: the same risk model, applied to contract findings.
 *
 * Three properties matter. The exploit-feed join reaches a document with no
 * metadata. Every factor says where its number came from, and an assumed one
 * says it is assumed. The order is total, so two runs over the same set cannot
 * disagree.
 */

import { describe, expect, it } from 'vitest';
import type { FeedCatalog, FeedStatus } from '../../src/feeds/types.js';
import { prioritizeFindings } from '../../src/policy/prioritize.js';
import { finding } from './helpers.js';

const NOW = '2026-12-19T12:00:00Z';

function status(id: 'kev' | 'epss' | 'nvd', state: FeedStatus['state']): FeedStatus {
  return {
    id,
    state,
    reason: `${id} fixture is ${state}`,
    read:
      state === 'absent'
        ? null
        : {
            feed: id,
            source: 'fixture',
            publishedAt: NOW,
            readAt: NOW,
            digest: 'sha256:00',
            rows: 1,
            etag: null,
            lastModified: null,
          },
  };
}

function catalog(): FeedCatalog {
  return {
    kev: new Map([
      [
        'CVE-2021-44228',
        { cve: 'CVE-2021-44228', dateAdded: '2021-12-10', dueDate: null, knownRansomware: true, vendorProject: null, product: null, name: null },
      ],
    ]),
    epss: new Map([['CVE-2019-0708', { cve: 'CVE-2019-0708', probability: 0.91, percentile: 0.99 }]]),
    nvd: new Map(),
    status: { kev: status('kev', 'current'), epss: status('epss', 'current'), nvd: status('nvd', 'absent') },
    cacheDir: '(test)',
  };
}

describe('prioritizing findings', () => {
  it('joins KEV and EPSS from the catalog and names the feed in the evidence', () => {
    const scored = prioritizeFindings(
      [
        finding({ id: 'fnd_kev', title: 'log4j CVE-2021-44228' }),
        finding({ id: 'fnd_epss', title: 'rdp CVE-2019-0708' }),
      ],
      catalog()
    );
    const kev = scored.find((entry) => entry.id === 'fnd_kev');
    const epss = scored.find((entry) => entry.id === 'fnd_epss');
    expect(kev?.cve).toBe('CVE-2021-44228');
    expect(kev?.exploitation.band).toBe('kev');
    expect(kev?.exploitation.evidence).toContain('CISA KEV');
    expect(kev?.factors.find((factor) => factor.name === 'exploitability')).toMatchObject({
      value: 1,
      provenance: 'measured',
      source: 'kev',
    });
    expect(epss?.exploitation.band).toBe('epss');
    expect(epss?.factors.find((factor) => factor.name === 'exploitability')?.value).toBe(0.8);
    // Same severity, same reachability: the known-exploited one comes first.
    expect(scored.map((entry) => entry.id).indexOf('fnd_kev')).toBeLessThan(scored.map((entry) => entry.id).indexOf('fnd_epss'));
  });

  it('reads reachability from the finding state and explains it', () => {
    const [reachable] = prioritizeFindings([finding({ state: 'reachable', title: 'no cve' })], catalog());
    const reachability = reachable?.factors.find((factor) => factor.name === 'reachability');
    expect(reachability).toMatchObject({ value: 0.8, provenance: 'measured', source: 'graph' });
    expect(reachability?.evidence).toContain('reachable');

    const [exploitable] = prioritizeFindings([finding({ state: 'exploitable', title: 'no cve' })], catalog());
    expect(exploitable?.factors.find((factor) => factor.name === 'reachability')).toMatchObject({ value: 1, source: 'proof' });
  });

  it('never leaves a factor unexplained: an assumed factor says it was assumed', () => {
    const [entry] = prioritizeFindings([finding({})], catalog());
    expect(entry?.factors.map((factor) => factor.name)).toEqual([
      'base',
      'reachability',
      'exposure',
      'exploitability',
      'assetValue',
    ]);
    for (const factor of entry?.factors ?? []) {
      expect(factor.evidence.length).toBeGreaterThan(0);
      if (factor.provenance === 'assumed') expect(factor.evidence).toMatch(/assumed default|nothing measured/);
    }
    expect(entry?.uncertain).toBe(true);
  });

  it('reports exploitability unknown, never none, when no catalog was read', () => {
    const [entry] = prioritizeFindings([finding({ title: 'CVE-2021-44228' })]);
    expect(entry?.exploitation.band).toBe('unknown');
    expect(entry?.factors.find((factor) => factor.name === 'exploitability')?.provenance).toBe('assumed');
    expect(entry?.factors.find((factor) => factor.name === 'exploitability')?.evidence).toMatch(/CISA KEV unreadable/);
  });

  it('is deterministic: shuffled input gives byte-identical output', () => {
    const findings = [
      finding({ id: 'fnd_c', severity: 'medium', title: 'CVE-2021-44228' }),
      finding({ id: 'fnd_a', severity: 'high', title: 'other' }),
      finding({ id: 'fnd_b', severity: 'high', title: 'CVE-2019-0708' }),
      finding({ id: 'fnd_d', severity: 'low', state: 'unreachable', title: 'dead code' }),
    ];
    const first = JSON.stringify(prioritizeFindings(findings, catalog()));
    for (const order of [[3, 2, 1, 0], [1, 0, 3, 2], [2, 3, 0, 1]]) {
      const shuffled = order.map((index) => findings[index]!);
      expect(JSON.stringify(prioritizeFindings(shuffled, catalog()))).toBe(first);
    }
  });
});
