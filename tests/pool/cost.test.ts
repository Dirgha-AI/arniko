/**
 * The two costs, kept apart.
 *
 * The design's whole economic argument is a ratio of about four thousand to one
 * between compute and a person's decision, so a single blended figure would hide
 * the only thing a funder needs to know. These tests assert that the measured
 * figure comes from work this process actually did, and that the assumed one is
 * labelled as an assumption.
 */

import { describe, expect, it } from 'vitest';
import { costSummary, measureAdmission } from '../../src/pool/index.js';
import { validItem } from './factory.js';

const items = [validItem(), validItem({ vulnerability: 'CVE-2019-0708', scope: { kind: 'package', purl: 'pkg:npm/rdp@1.0.0' } })];

describe('measuring admission', () => {
  it('measures the CPU this process spent on the real item set', () => {
    const measurement = measureAdmission(items, 'seed-for-measurement');
    expect(measurement.records).toBe(2);
    expect(measurement.cpuMs).toBeGreaterThan(0);
    expect(measurement.cpuMsPerRecord).toBeGreaterThan(0);
    expect(measurement.eurPerRecordCompute).toBeGreaterThan(0);
  });

  it('prices compute at a stated vCPU rate rather than a guessed one', () => {
    const measurement = measureAdmission(items, 'seed-for-measurement');
    const cpuSeconds = measurement.cpuMs / 1000;
    expect(measurement.eurPerRecordCompute).toBeCloseTo((cpuSeconds / 3600) * measurement.eurPerVcpuHour / 2, 12);
  });

  it('is four orders of magnitude below the review cost, which is the point of the design', () => {
    const summary = costSummary(measureAdmission(items, 'seed-for-measurement'));
    expect(summary.eurPerRecordReview).toBeGreaterThan(summary.eurPerRecordCompute * 1000);
    expect(summary.eurPerRecordReview).toBeCloseTo(9.23, 2);
  });

  it('reports the measured figure and the assumed one in separate fields, with its basis', () => {
    const summary = costSummary(measureAdmission(items, 'seed-for-measurement'));
    expect(summary.note).toMatch(/^measured €.*compute per record; assumed €9\.23 review per record$/);
    expect(summary.basis.reviewMinutes).toBe(12);
    expect(summary.basis.source).toMatch(/measured/);
  });
});
