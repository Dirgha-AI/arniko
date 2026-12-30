/**
 * Syft adapter: SBOM generation as findings.
 *
 * Syft catalogs the packages in a tree or image and writes a CycloneDX (or
 * SPDX) document. It does not decide whether anything is wrong, so this adapter
 * does not pretend it did: each component becomes one `info` finding that
 * states a package is present, with its purl and declared licence. A consumer
 * that wants defects pairs it with a matcher (grype reads the same SBOM); a
 * consumer that wants the inventory reads the findings.
 *
 * What the adapter refuses to do is call an empty catalogue a clean tree. A
 * document with no `components` array is a parse failure, and a component list
 * that is empty is the tool saying it found nothing to catalogue, which is a
 * completed run with no findings rather than a scan that did not happen.
 *
 * Requires: syft (https://github.com/anchore/syft#installation).
 */

import { probeOnce } from './availability.js';
import { completedResult, failedResult, skippedResult } from './contract.js';
import { runTool } from './execution.js';
import { SIGNALS } from './signals.js';
import type { ScanFinding, ScanResult, ScanTarget } from '../types/index.js';

interface CycloneDxLicence {
  license?: { id?: string; name?: string };
}

interface CycloneDxComponent {
  type?: string;
  name?: string;
  version?: string;
  purl?: string;
  licenses?: CycloneDxLicence[];
}

export interface CycloneDxDocument {
  bomFormat?: string;
  specVersion?: string;
  components?: CycloneDxComponent[];
  metadata?: { component?: { name?: string; version?: string } };
}

export interface SyftScannerConfig {
  binary?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
}

/** The licence a CycloneDX component declares, as one readable string. */
function licenceOf(component: CycloneDxComponent): string | undefined {
  const named = (component.licenses ?? [])
    .map((entry) => entry.license?.id ?? entry.license?.name)
    .filter((value): value is string => Boolean(value));
  return named.length > 0 ? [...new Set(named)].join(' AND ') : undefined;
}

export class SyftScanner {
  private readonly config: SyftScannerConfig;

  constructor(config: SyftScannerConfig = {}) {
    this.config = config;
  }

  private get binary(): string {
    return this.config.binary ?? 'syft';
  }

  async checkInstalled(): Promise<boolean> {
    return probeOnce(this.binary, ['--version'], 20_000);
  }

  async run(target: ScanTarget): Promise<ScanResult> {
    const startedAt = new Date();
    if (!(await this.checkInstalled())) {
      return skippedResult(
        'syft',
        target,
        startedAt,
        `syft CLI not found (checked \`${this.binary} --version\`); install from https://github.com/anchore/syft#installation`
      );
    }

    try {
      const run = await runTool(
        {
          tool: 'syft',
          bin: this.binary,
          args: ['scan', target.identifier, '--output', 'cyclonedx-json', '--quiet'],
          signals: SIGNALS['syft'],
          timeoutMs: this.config.timeoutMs,
          ...(this.config.maxOutputBytes === undefined ? {} : { maxOutputBytes: this.config.maxOutputBytes }),
        },
        (text) => this.readDocument(text)
      );
      if (run.outcome === 'failed') {
        return failedResult('syft', target, startedAt, run.reason, [], run.failureKind);
      }

      const findings = this.findingsFrom(run.report);
      return completedResult('syft', target, startedAt, findings, {
        bomFormat: run.report.bomFormat,
        specVersion: run.report.specVersion,
        components: findings.length,
      });
    } catch (error) {
      return failedResult('syft', target, startedAt, error instanceof Error ? error.message : String(error), [], 'internal');
    }
  }

  private readDocument(text: string): CycloneDxDocument {
    const parsed = JSON.parse(text) as CycloneDxDocument;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.bomFormat !== 'CycloneDX') {
      throw new Error('syft report is not a CycloneDX document');
    }
    if (!Array.isArray(parsed.components)) {
      throw new Error('syft report has no `components` array');
    }
    for (const [index, component] of parsed.components.entries()) {
      if (!component || typeof component !== 'object' || Array.isArray(component)) {
        throw new Error(`syft report component ${index} is not an object`);
      }
      if (component.licenses === undefined) continue;
      if (!Array.isArray(component.licenses)) {
        throw new Error(`syft report component ${index} has a non-array \`licenses\``);
      }
      for (const entry of component.licenses) {
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          throw new Error(`syft report component ${index} has a non-object licence entry`);
        }
        if (entry.license !== undefined && (!entry.license || typeof entry.license !== 'object' || Array.isArray(entry.license))) {
          throw new Error(`syft report component ${index} has a malformed licence object`);
        }
      }
    }
    return parsed;
  }

  /** One inventory finding per component. Presence is not a defect: the severity is `info`. */
  private findingsFrom(document: CycloneDxDocument): ScanFinding[] {
    return (document.components ?? []).map((component) => {
      const name = component.name ?? 'unknown package';
      const version = component.version ?? 'unknown version';
      const licence = licenceOf(component);
      return {
        id: component.purl ?? `${name}@${version}`,
        tool: 'syft',
        ruleId: 'sbom-component',
        category: 'sbom-component',
        severity: 'info',
        title: `${name}@${version}`,
        description: `SBOM component (${component.type ?? 'unknown type'})${licence ? `, licence ${licence}` : ', no licence declared'}`,
        metadata: {
          purl: component.purl,
          type: component.type,
          licence: licence ?? null,
          bomFormat: document.bomFormat,
          specVersion: document.specVersion,
        },
      };
    });
  }
}

export function createSyftScanner(config: SyftScannerConfig = {}): SyftScanner {
  return new SyftScanner(config);
}
