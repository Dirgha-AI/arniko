import { execSync } from 'node:child_process';

export function listDir(directory: string): string {
  return execSync(`ls ${directory}`, { encoding: 'utf8' }); // ARNIKO-SINK
}
