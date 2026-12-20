/**
 * The scanner network ceiling.
 *
 * The profile is a fact each adapter declares; the mode is the operator's
 * ceiling. These tests hold the two apart: a new adapter with no profile fails,
 * an offline deployment still runs the scanners that never open a socket, and a
 * scanner that admits it needs the network is skipped with a reason rather than
 * silently omitted.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { ArnikoOrchestrator } from '../../src/orchestrator.js';
import { scannerEnv } from '../../src/scanners/env.js';
import { scanners } from '../../src/scanners/index.js';
import {
  NETWORK_ENV_VARS,
  NETWORK_MODE_ENV,
  networkDecision,
  networkModeFrom,
  parseNetworkMode,
  type NetworkMode,
  type NetworkProfile,
} from '../../src/scanners/network-profile.js';
import { planRuleSources, RULE_TERMS_ENV } from '../../src/scanners/ruleSources.js';

const PROFILES: NetworkProfile[] = ['none', 'local-service', 'external'];

describe('the registry declares a network profile', () => {
  it('gives every scanner one of the three profiles', () => {
    for (const [tool, registration] of Object.entries(scanners)) {
      expect(PROFILES, `${tool} declares an unknown profile`).toContain(registration.network);
    }
  });

  it('never calls an HTTP adapter offline-safe', () => {
    for (const [tool, registration] of Object.entries(scanners)) {
      if (registration.transport !== 'http') continue;
      expect(registration.network, `${tool} calls a service but claims no network`).not.toBe('none');
    }
  });

  it('names the scanners that need egress so the mode can act on them', () => {
    expect(scanners['trivy']?.network).toBe('external');
    expect(scanners['snyk']?.network).toBe('external');
    expect(scanners['socket']?.network).toBe('external');
    expect(scanners['arniko-secrets']?.network).toBe('none');
    expect(scanners['bandit']?.network).toBe('none');
    expect(scanners['falco']?.network).toBe('local-service');
  });
});

describe('the network decision', () => {
  it('online runs every profile', () => {
    for (const profile of PROFILES) expect(networkDecision(profile, 'online').ok).toBe(true);
  });

  it('local runs none and local-service, and refuses external', () => {
    expect(networkDecision('none', 'local').ok).toBe(true);
    expect(networkDecision('local-service', 'local').ok).toBe(true);
    const external = networkDecision('external', 'local');
    expect(external.ok).toBe(false);
    expect(external.reason).toMatch(/ARNIKO_NETWORK_MODE=local/);
  });

  it('offline runs only none', () => {
    expect(networkDecision('none', 'offline').ok).toBe(true);
    for (const profile of ['local-service', 'external'] as const) {
      const decision = networkDecision(profile, 'offline');
      expect(decision.ok, profile).toBe(false);
      expect(decision.reason).toMatch(/ARNIKO_NETWORK_MODE=offline/);
    }
  });

  it('refuses an adapter that declares no profile at all', () => {
    const decision = networkDecision(undefined, 'online');
    expect(decision.ok).toBe(false);
    expect(decision.reason).toMatch(/declares no network profile/);
  });
});

describe('reading the mode', () => {
  it('defaults to online, which is the pre-existing behaviour', () => {
    expect(parseNetworkMode(undefined)).toBe('online');
    expect(parseNetworkMode('')).toBe('online');
    expect(networkModeFrom({})).toBe('online');
  });

  it('accepts the profile spellings as aliases', () => {
    expect(parseNetworkMode('offline')).toBe('offline');
    expect(parseNetworkMode('none')).toBe('offline');
    expect(parseNetworkMode('local')).toBe('local');
    expect(parseNetworkMode('local-service')).toBe('local');
    expect(parseNetworkMode('online')).toBe('online');
    expect(parseNetworkMode('external')).toBe('online');
  });

  it('refuses a typo instead of guessing a wider mode', () => {
    expect(() => parseNetworkMode('oflline')).toThrow(NETWORK_MODE_ENV);
    expect(() => networkModeFrom({ ARNIKO_NETWORK_MODE: 'oflline' })).toThrow(/offline, local or online/);
  });
});

describe('the scanner environment', () => {
  it('strips every proxy variable, even one an adapter names', () => {
    const base: NodeJS.ProcessEnv = { PATH: '/usr/bin' };
    for (const key of NETWORK_ENV_VARS) base[key] = 'http://proxy.example:3128';
    const env = scannerEnv([...NETWORK_ENV_VARS], base);

    expect(env.PATH).toBe('/usr/bin');
    for (const key of NETWORK_ENV_VARS) expect(env[key], key).toBeUndefined();
  });
});

describe('rule sources under a network ceiling', () => {
  it('drops a registry pack when the mode cannot fetch it', () => {
    for (const mode of ['offline', 'local'] as const) {
      const plan = planRuleSources(
        { rules: ['semgrep-security-audit', 'arniko-core'] },
        { [NETWORK_MODE_ENV]: mode, [RULE_TERMS_ENV]: 'semgrep-security-audit' },
        'self-hosted',
      );

      expect(plan.used.map((entry) => entry.source.id)).toEqual(['arniko-core']);
      expect(plan.excluded.map((entry) => entry.id)).toContain('semgrep-security-audit');
      expect(plan.excluded.find((entry) => entry.id === 'semgrep-security-audit')?.reason).toMatch(
        new RegExp(`ARNIKO_NETWORK_MODE=${mode}`),
      );
    }
  });

  it('keeps a registry pack online when its terms were accepted', () => {
    const plan = planRuleSources(
      { rules: ['semgrep-security-audit', 'arniko-core'] },
      { [NETWORK_MODE_ENV]: 'online', [RULE_TERMS_ENV]: 'semgrep-security-audit' },
      'self-hosted',
    );

    expect(plan.used.map((entry) => entry.source.id)).toContain('semgrep-security-audit');
    expect(plan.excluded).toEqual([]);
  });
});

describe('the orchestrator applies the ceiling', () => {
  const orchestrators: ArnikoOrchestrator[] = [];

  afterEach(async () => {
    await Promise.all(orchestrators.map((orchestrator) => orchestrator.close()));
    orchestrators.length = 0;
  });

  async function skipReason(mode: NetworkMode, tool: string): Promise<string> {
    const orchestrator = new ArnikoOrchestrator({
      scanners: { [tool]: { enabled: true } },
      networkMode: mode,
    });
    orchestrators.push(orchestrator);

    const scanId = await orchestrator.startScan('user-1', 'repository', '.', [tool]);
    // Ten seconds, not the 2.5 the arithmetic suggests: starting a scan loads
    // the module graph and the schema, and a loaded host takes seconds.
    for (let attempt = 0; attempt < 400; attempt += 1) {
      if (await orchestrator.isComplete(scanId)) break;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }

    const details = await orchestrator.getScanDetails(scanId);
    const report = details?.scanners.find((entry) => entry.tool === tool);
    expect(report?.status).toBe('skipped');
    return report?.reason ?? '';
  }

  it('skips an external scanner in offline mode and says which mode did it', async () => {
    expect(await skipReason('offline', 'trivy')).toMatch(/ARNIKO_NETWORK_MODE=offline/);
  }, 20_000);

  it('skips an external scanner in local mode too', async () => {
    expect(await skipReason('local', 'trivy')).toMatch(/ARNIKO_NETWORK_MODE=local/);
  }, 20_000);
});
