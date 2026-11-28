import { exec } from 'node:child_process';

export function cleanup(): void {
  exec("rm -rf /srv/cache");
}
