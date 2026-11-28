import { vm } from 'node:vm';

export function loadFixture(): unknown {
  return vm.runInNewContext("({ ok: true })");
}
