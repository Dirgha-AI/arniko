import { isIP } from 'node:net';

/**
 * The API accepts a user-selected LLM/API target. That is a useful feature and
 * an outbound-connection primitive. The scanner adapters must not be the first
 * place a private or metadata destination is refused.
 *
 * This is a fast, deterministic pre-check. It is not a replacement for the
 * connect-time egress broker: a public hostname can still resolve to a private
 * address, and only the safe connector can prove which address was dialed.
 */
export interface TargetPolicyResult {
  ok: boolean;
  reason?: string;
}

const METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);

function stripBrackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

function isPrivateIpv4(host: string): boolean {
  const parts = host.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === undefined || b === undefined) return false;
  return (
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a === 0
  );
}

function isPrivateIpv6(host: string): boolean {
  const lower = host.toLowerCase();
  return (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fe80:') ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('::ffff:127.') ||
    lower.startsWith('::ffff:10.') ||
    lower.startsWith('::ffff:192.168.') ||
    lower.startsWith('::ffff:169.254.')
  );
}

function isPrivateHost(hostname: string): boolean {
  const host = stripBrackets(hostname).toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (METADATA_HOSTS.has(host)) return true;
  const family = isIP(host);
  if (family === 4) return isPrivateIpv4(host);
  if (family === 6) return isPrivateIpv6(host);
  return false;
}

function allowedHosts(env: NodeJS.ProcessEnv): string[] {
  return (env.ARNIKO_ALLOWED_LLM_HOSTS ?? '')
    .split(',')
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean);
}

function hostMatches(host: string, allowed: string): boolean {
  if (allowed.startsWith('*.')) {
    const suffix = allowed.slice(1);
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === allowed;
}

export function validateScanTarget(
  targetType: string,
  targetId: string,
  env: NodeJS.ProcessEnv = process.env,
): TargetPolicyResult {
  if (targetType !== 'api' && targetType !== 'llm') return { ok: true };

  let url: URL;
  try {
    url = new URL(targetId);
  } catch {
    return { ok: false, reason: 'an api/llm target must be an absolute URL' };
  }

  if (url.username || url.password) {
    return { ok: false, reason: 'an api/llm target must not carry userinfo' };
  }

  const host = url.hostname.toLowerCase();
  const localAllowed = env.ARNIKO_ALLOW_LOCAL_LLM === '1';
  const isLocal = host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1' || host === '[::1]' || host === '::1';

  if (isPrivateHost(host) && !(isLocal && localAllowed)) {
    return {
      ok: false,
      reason: 'an api/llm target may not be a loopback, private, link-local or metadata address',
    };
  }

  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal && localAllowed)) {
    return {
      ok: false,
      reason: 'an api/llm target must use https, except an explicitly allowed local endpoint',
    };
  }

  const allowed = allowedHosts(env);
  if (allowed.length > 0 && !allowed.some((entry) => hostMatches(host, entry))) {
    return {
      ok: false,
      reason: `host ${host} is not in ARNIKO_ALLOWED_LLM_HOSTS`,
    };
  }

  return { ok: true };
}
