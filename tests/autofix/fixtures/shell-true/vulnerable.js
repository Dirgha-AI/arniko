import { spawnSync } from 'node:child_process';

export function status() {
  return spawnSync('git', ['status', '--short'], { shell: true });
}
