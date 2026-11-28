import { execSync } from 'node:child_process';

/**
 * The tainted parameter is the second one, and the guard means a harness that
 * puts the payload in the first slot verifies nothing at all.
 */
export function listDir(retries: string, directory: string): string {
  if (!directory) return '';
  if (retries === 'none') return '';
  return execSync(`ls ${directory}`, { encoding: 'utf8' }); // ARNIKO-SINK
}
