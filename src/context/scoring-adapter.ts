/**
 * Adapter: the exposure provider the scoring engine will call.
 *
 * `src/scoring` does not exist yet in this tree, so this file states the shape
 * the scoring engine needs and implements it against manifests. When the factor
 * model lands, wiring is one commit and no change here:
 *
 * ```ts
 * const providers = [
 *   new AssumedExposureProvider(),               // returns unknown, 0.5
 *   await ManifestExposureProvider.load(root),   // this file: measured, 0.1..1.0
 * ];
 * const engine = new ScoringEngine({ providers });
 * ```
 *
 * The contract the provider keeps:
 *
 * - `resolve()` returns the exposure factor on the 1.0 / 0.7 / 0.5 / 0.4 / 0.1
 *   scale from `ARNIKO-BUSINESS.md` §2, plus the evidence behind it.
 * - `measured` is true only when a manifest was read to produce the value. A
 *   provider that guessed sets it false, and the engine must then treat the
 *   factor as unknown rather than trusting the number.
 * - `resolve()` never throws. An unreadable tree produces an unknown verdict, so
 *   a scan never fails because context was unavailable.
 * - The verdict carries the manifests it rests on, so a report can show the
 *   difference between "no deployment found" and "nothing was analysed".
 *
 * The provider is built once per scan from a topology; a second call with the
 * same file returns the same answer, because everything is resolved at load time.
 */

import { exposureForFile, unknownExposure } from './exposure.js';
import { buildTopology } from './topology.js';
import type { DeploymentTopology, Evidence, ExposureFactor, ExposureLabel, TopologyOptions } from './types.js';

/** What the scoring engine asks: where a finding lives. */
export interface ExposureQuery {
  /** Repository-relative path of the file the finding is in. */
  path: string;
  /** Optional service id, when the engine already knows which service it means. */
  service?: string;
}

/** What the provider answers. */
export interface ExposureVerdict {
  factor: number;
  label: ExposureLabel;
  /** False when no manifest produced this value; the engine should treat it as unknown. */
  measured: boolean;
  /** The service whose code holds the path, or null when none claims it. */
  service: string | null;
  provenance: ExposureFactor['provenance'];
  evidence: Evidence[];
}

export interface ExposureProvider {
  readonly id: string;
  resolve(query: ExposureQuery): ExposureVerdict;
}

export class ManifestExposureProvider implements ExposureProvider {
  readonly id = 'manifest-deployment-context';

  private constructor(private readonly topology: DeploymentTopology) {}

  static async load(root: string, options: TopologyOptions = {}): Promise<ManifestExposureProvider> {
    return new ManifestExposureProvider(await buildTopology(root, options));
  }

  /** Built from an existing topology, for a caller that already has one. */
  static from(topology: DeploymentTopology): ManifestExposureProvider {
    return new ManifestExposureProvider(topology);
  }

  resolve(query: ExposureQuery): ExposureVerdict {
    try {
      const named = query.service
        ? this.topology.services.find((service) => service.id === query.service)
        : undefined;
      if (named) {
        return {
          factor: named.exposure.value,
          label: named.exposure.label,
          measured: named.exposure.provenance.measured,
          service: named.id,
          provenance: named.exposure.provenance,
          evidence: named.exposure.evidence,
        };
      }
      const resolved = exposureForFile(this.topology, query.path);
      return {
        factor: resolved.factor.value,
        label: resolved.factor.label,
        measured: resolved.factor.provenance.measured,
        service: resolved.service?.id ?? null,
        provenance: resolved.factor.provenance,
        evidence: resolved.factor.evidence,
      };
    } catch (error) {
      const factor = unknownExposure(
        `The deployment context could not be read (${error instanceof Error ? error.message : String(error)}), so the exposure factor is unknown.`
      );
      return {
        factor: factor.value,
        label: factor.label,
        measured: false,
        service: null,
        provenance: factor.provenance,
        evidence: [],
      };
    }
  }
}
