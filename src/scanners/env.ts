/**
 * A scanner's environment is not Arniko's environment.
 *
 * A CLI scanner runs on the host in this build, so it inherits everything in
 * `process.env` unless an adapter narrows it. That includes the database URL,
 * API keys, cloud credentials and unrelated service tokens. This helper keeps
 * the OS-level values a tool needs to locate its runtime and files, and lets an
 * adapter name the one or two tool-specific variables it actually requires.
 *
 * It is deliberately an allowlist. A new credential does not become visible to
 * every scanner because someone added it to the shell.
 */
import { NETWORK_ENV_VARS } from './network-profile.js';

const BASE_ALLOW = [
  'PATH',
  'Path',
  'HOME',
  'USERPROFILE',
  'TMPDIR',
  'TMP',
  'TEMP',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'SystemRoot',
  'windir',
  'ComSpec',
  'PATHEXT',
  'NODE_EXTRA_CA_CERTS',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
] as const;

export function scannerEnv(
  extra: readonly string[] = [],
  base: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const key of [...BASE_ALLOW, ...extra]) {
    if ((NETWORK_ENV_VARS as readonly string[]).includes(key)) continue;
    const value = base[key];
    if (typeof value === 'string') out[key] = value;
  }
  return out;
}
