import { child_process } from 'node:child_process';

export function runCommand(cmd: string): void {
  child_process.exec(`convert ${cmd}`, () => undefined);
}
