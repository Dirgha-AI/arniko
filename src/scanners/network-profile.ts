/**
 * What a scanner is allowed to reach.
 *
 * A scan is run on data an attacker may have written, and several scanners are
 * network clients: they fetch advisory databases, call a vendor API or probe a
 * model endpoint. The profile is a declaration of what the adapter needs, and
 * the mode is the operator's ceiling. The two are compared deterministically,
 * before a scanner runs, so a strict-offline deployment is a set of skipped
 * scanners with reasons rather than a promise that no socket was opened.
 *
 * This is a policy boundary, not a sandbox. A CLI tool is still a child process
 * with the host's network stack; an operator who needs egress blocked entirely
 * must also run Arniko in a network namespace or container. The mode is useful
 * because it removes every adapter that admits it needs the network, and
 * because a skipped scanner is visible in the report instead of a clean one.
 */

export type NetworkProfile = 'none' | 'local-service' | 'external';
export type NetworkMode = 'offline' | 'local' | 'online';

/** The environment variable an operator sets. */
export const NETWORK_MODE_ENV = 'ARNIKO_NETWORK_MODE';

/**
 * Proxy variables are never passed to a scanner.
 *
 * Even a scanner that legitimately needs the network should not inherit a
 * proxy URL from Arniko's environment: it may carry credentials, and a proxy is
 * an outbound path the operator did not choose for that tool. An adapter that
 * needs one names it explicitly, and `scannerEnv` still removes it.
 */
export const NETWORK_ENV_VARS = [
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'all_proxy',
  'no_proxy',
] as const;

export interface NetworkDecision {
  ok: boolean;
  reason?: string;
}

/**
 * Reads a mode, refusing a value the product does not understand.
 *
 * A typo must not widen egress: `ARNIKO_NETWORK_MODE=oflline` is an error at
 * start-up, not a request that silently means `online`.
 */
export function parseNetworkMode(value: string | undefined): NetworkMode {
  if (value === undefined || value.trim() === '') return 'online';
  switch (value.trim().toLowerCase()) {
    case 'online':
    case 'external':
      return 'online';
    case 'local':
    case 'local-service':
      return 'local';
    case 'offline':
    case 'none':
      return 'offline';
    default:
      throw new Error(
        `${NETWORK_MODE_ENV}=${JSON.stringify(value)} is not a network mode; use offline, local or online`,
      );
  }
}

export function networkModeFrom(env: NodeJS.ProcessEnv = process.env): NetworkMode {
  return parseNetworkMode(env[NETWORK_MODE_ENV]);
}

/**
 * Whether a scanner with this declared profile may run under this mode.
 *
 * `none` always runs. `local-service` runs when the mode permits local
 * services. `external` runs only when the operator has allowed egress. An
 * unknown profile is refused: a registration that forgot to declare one is not
 * silently treated as offline-safe.
 */
export function networkDecision(profile: NetworkProfile | undefined, mode: NetworkMode): NetworkDecision {
  if (profile === undefined) {
    return { ok: false, reason: 'the scanner declares no network profile, so it is not run' };
  }
  if (profile === 'none' || mode === 'online') return { ok: true };
  if (profile === 'local-service' && mode === 'local') return { ok: true };

  const needs = profile === 'local-service' ? 'a service on this host' : 'external network access';
  return {
    ok: false,
    reason: `${NETWORK_MODE_ENV}=${mode} does not allow ${needs}; the scanner was skipped rather than run without the network it declares`,
  };
}
