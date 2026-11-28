import { execFileSync } from 'node:child_process';

export function listDir(directory: string): string {
  return execFileSync('ls', [directory], { encoding: 'utf8' }); // ARNIKO-SINK
}
