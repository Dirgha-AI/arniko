import { execFileSync } from 'node:child_process';

export function listDir(retries: string, directory: string): string {
  if (!directory) return '';
  if (retries === 'none') return '';
  return execFileSync('ls', [directory], { encoding: 'utf8' }); // ARNIKO-SINK
}
