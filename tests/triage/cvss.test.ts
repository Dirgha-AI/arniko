/**
 * CVSS: the specification's worked vectors, and the same answers the reference
 * calculator gives for v4.
 *
 * The v4 expectations were produced by the FIRST reference calculator
 * (BSD-2-Clause) and are pinned here as numbers, so this suite checks this
 * implementation against the specification's arithmetic and not against itself.
 */

import { describe, expect, it } from 'vitest';
import {
  cvssRating,
  parseCvss,
  scoreCvssV3,
  scoreCvssV4,
  severityFromCvssScore,
} from '../../src/triage/index.js';

describe('CVSS v3.0/v3.1 base score', () => {
  it('scores known NVD vectors', () => {
    // Log4Shell, CVE-2021-44228.
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')).toBe(10);
    // Heartbleed, CVE-2014-0160.
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')).toBe(7.5);
    // EternalBlue, CVE-2017-0144.
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(8.1);
    // Spring4Shell, CVE-2022-22965.
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    expect(scoreCvssV3('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')).toBe(7.8);
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N')).toBe(6.4);
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')).toBe(6.1);
  });

  it('scores a v3.0 vector with the same base formula', () => {
    expect(scoreCvssV3('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
  });

  it('returns zero for a vector with no impact', () => {
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')).toBe(0);
  });

  it('refuses a malformed vector rather than guessing', () => {
    expect(scoreCvssV3('CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBeNull();
    expect(scoreCvssV3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H')).toBeNull();
    expect(scoreCvssV3('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeNull();
    expect(scoreCvssV3('not a vector')).toBeNull();
    expect(scoreCvssV3('CVSS:3.1/AV:N/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBeNull();
  });
});

describe('CVSS v4.0 base score', () => {
  it('scores the reference calculator vectors', () => {
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBe(9.3);
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H')).toBe(10);
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBe(9.2);
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N')).toBe(5.3);
    expect(scoreCvssV4('CVSS:4.0/AV:L/AC:H/AT:N/PR:H/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBe(5.4);
    expect(scoreCvssV4('CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L')).toBe(1);
    expect(scoreCvssV4('CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:H/SC:N/SI:N/SA:N')).toBe(7.2);
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L')).toBe(6.9);
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:H/SC:N/SI:N/SA:N')).toBe(8.8);
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N')).toBe(9.3);
  });

  it('reads a threat metric without letting it move the base score', () => {
    // E is not a base metric; the base score is the same with it present.
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A')).toBe(9.3);
  });

  it('returns zero when nothing is impacted', () => {
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N')).toBe(0);
  });

  it('refuses a malformed vector rather than guessing', () => {
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N')).toBeNull();
    expect(scoreCvssV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:Z')).toBeNull();
    expect(scoreCvssV4('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBeNull();
  });
});

describe('one entry point', () => {
  it('parses both versions and keeps the metrics', () => {
    const v3 = parseCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    expect(v3).toMatchObject({ version: '3.1', baseScore: 9.8, rating: 'critical', metrics: { AV: 'N', S: 'U' } });
    const v30 = parseCvss('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    expect(v30?.version).toBe('3.0');
    const v4 = parseCvss('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
    expect(v4).toMatchObject({ version: '4.0', baseScore: 9.3, rating: 'critical' });
    expect(v4?.metrics['AT']).toBe('N');
  });

  it('returns null for anything that is not a supported vector', () => {
    expect(parseCvss('')).toBeNull();
    expect(parseCvss('CVSS:2.0/AV:N')).toBeNull();
    expect(parseCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:Z')).toBeNull();
  });

  it('maps scores to the specification rating and Arniko severity', () => {
    expect(cvssRating(0)).toBe('none');
    expect(cvssRating(3.9)).toBe('low');
    expect(cvssRating(4)).toBe('medium');
    expect(cvssRating(6.9)).toBe('medium');
    expect(cvssRating(7)).toBe('high');
    expect(cvssRating(8.9)).toBe('high');
    expect(cvssRating(9)).toBe('critical');
    expect(cvssRating(10)).toBe('critical');
    expect(severityFromCvssScore(0)).toBe('info');
    expect(severityFromCvssScore(5.5)).toBe('medium');
    expect(severityFromCvssScore(9.8)).toBe('critical');
  });
});
