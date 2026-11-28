/**
 * What one record actually costs, measured here rather than modelled elsewhere.
 *
 * There are two numbers in the design and they are four thousand times apart:
 * compute is about five hundredths of a cent per record, and a person deciding
 * whether to believe the machine is €9.23. Reporting them as one figure would hide
 * the only fact that matters about this system, which is that the humans are the
 * cost and the compute is free.
 *
 * So `admissionCost` measures the work a publish actually does — canonical JSON,
 * two SHA-256s, one Merkle path, one signature amortised over the bundle — on this
 * machine and in this process, and returns euros computed from a declared hourly
 * rate. The review figure travels beside it, marked as the assumption it is.
 */

import { canonicalJson } from '../contract/canonical.js';
import { inclusionPath, leafDigest, merkleRoot, publicKeyHex, signHeader, signingKey } from './seal.js';
import type { BundleCost, PoolItem } from './types.js';
import { EUR_PER_VCPU_HOUR, REVIEW_EUR_PER_HOUR, REVIEW_MINUTES } from './publish.js';

export interface AdmissionMeasurement {
  records: number;
  /** Wall-clock milliseconds for the measurement itself. */
  wallMs: number;
  /** CPU milliseconds the process spent, which is what a vCPU bill is computed from. */
  cpuMs: number;
  /** CPU milliseconds per record. */
  cpuMsPerRecord: number;
  eurPerRecordCompute: number;
  eurPerVcpuHour: number;
}

/**
 * Measures the admission work over a real item set.
 *
 * The measurement includes signing, because a bundle signs once but a record is
 * the unit the design prices; amortising the signature over the batch is what the
 * Merkle seal is for, and leaving it out would understate the difference between
 * per-item and per-bundle signing rather than measure it.
 */
export function measureAdmission(items: PoolItem[], seed: string): AdmissionMeasurement {
  const started = process.hrtime.bigint();
  const cpuStarted = process.cpuUsage();

  const leaves = items.map((item) => leafDigest(item));
  const root = merkleRoot(leaves);
  for (const [index] of items.entries()) inclusionPath(leaves, index);
  const key = signingKey(seed);
  signHeader(
    {
      schema: 'arniko.pool.bundle/1',
      bundle: 'measure/20260101/1',
      createdAt: new Date(0).toISOString(),
      issuer: 'measure',
      root,
      leaves: leaves.length,
      items: items.map((item) => item.id),
      withdrawn: [],
    },
    key
  );
  publicKeyHex(key);
  for (const item of items) canonicalJson(item);

  const cpu = process.cpuUsage(cpuStarted);
  const cpuMs = (cpu.user + cpu.system) / 1000;
  const wallMs = Number(process.hrtime.bigint() - started) / 1_000_000;
  const records = Math.max(items.length, 1);

  return {
    records: items.length,
    wallMs: Math.round(wallMs * 1000) / 1000,
    cpuMs: Math.round(cpuMs * 1000) / 1000,
    cpuMsPerRecord: Math.round((cpuMs / records) * 1000) / 1000,
    eurPerRecordCompute: (cpuMs / 1000 / 3600) * EUR_PER_VCPU_HOUR / records,
    eurPerVcpuHour: EUR_PER_VCPU_HOUR,
  };
}

/** The two numbers side by side, with the measured one and the assumed one labelled. */
export function costSummary(measurement: AdmissionMeasurement, records = measurement.records): BundleCost & { note: string } {
  const review = (REVIEW_MINUTES / 60) * REVIEW_EUR_PER_HOUR;
  return {
    records,
    wallMs: measurement.wallMs,
    cpuMs: measurement.cpuMs,
    eurPerRecordCompute: measurement.eurPerRecordCompute,
    eurPerRecordReview: review,
    basis: {
      eurPerVcpuHour: measurement.eurPerVcpuHour,
      reviewMinutes: REVIEW_MINUTES,
      reviewEurPerHour: REVIEW_EUR_PER_HOUR,
      source: 'compute measured on this machine at the plan\'s spot vCPU rate; review is a stated assumption of twelve loaded minutes',
    },
    note: `measured €${measurement.eurPerRecordCompute.toFixed(8)} compute per record; assumed €${review.toFixed(2)} review per record`,
  };
}
