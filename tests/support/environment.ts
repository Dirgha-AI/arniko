/**
 * What this machine can actually do.
 *
 * Two kinds of test depend on a capability of the host rather than on the code:
 * one needs a directory that cannot be read, the other needs a container with
 * resource limits. Both capabilities can be missing on a host that otherwise
 * looks ready. A process with `CAP_DAC_OVERRIDE` (root, or a container run with
 * the default capability set) reads a `0o000` directory without complaint, and
 * a nested container whose cgroup is threaded gets `docker: Error response from
 * daemon` for every `--memory`/`--cpus`/`--pids-limit` run even though the
 * daemon is up.
 *
 * In both cases the test would fail while the code under test is correct, and
 * the failure would be reported as a product defect. So each suite asks first,
 * and skips with the reason printed: the tests still run wherever the
 * capability exists, and a green run never means "this was checked" when it was
 * not.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export type Capability = { ok: true } | { ok: false; reason: string };

/** The first line of a tool's complaint, which is the part that names the cause. */
function firstLine(text: string): string {
  const line = text
    .split('\n')
    .map((part) => part.trim())
    .find((part) => part.length > 0);
  return line ?? 'no output';
}

/**
 * Whether a directory with mode `0o000` is really unreadable here.
 *
 * The check is the behaviour itself: make one, try to list it, and put the mode
 * back. A process that holds `CAP_DAC_OVERRIDE` lists it, and every assertion
 * built on the permission being denied would then describe a machine that is
 * not this one.
 */
export function canDenyRead(): Capability {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-deny-'));
  try {
    chmodSync(dir, 0o000);
    try {
      readdirSync(dir);
      return {
        ok: false,
        reason: 'a 0o000 directory is still readable (CAP_DAC_OVERRIDE), so a permission denial cannot be produced',
      };
    } catch {
      return { ok: true };
    }
  } finally {
    try {
      chmodSync(dir, 0o755);
    } catch {
      // Already restored, or the directory is gone.
    }
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Images that can be asked to exit 0 without a shell being present. */
function exitZeroCommand(image: string): string[] | undefined {
  const name = image.split(':')[0] ?? '';
  if (name === 'busybox' || name === 'alpine') return ['sh', '-c', 'exit 0'];
  if (name === 'node') return ['node', '-e', '0'];
  if (name === 'python' || name.startsWith('arniko-verify-python')) return ['python3', '-c', 'pass'];
  return undefined;
}

let sandboxProbe: Capability | undefined;

/**
 * Whether a container can be started with the limits the verifier's sandbox
 * uses. The daemon answering is not enough: the flags are applied at container
 * start, so the probe starts one.
 *
 * A host with no local image to start says yes, because nothing here can prove
 * otherwise and the suites that need it pull or build their own image anyway —
 * a real refusal there still reports docker's own words.
 */
export function sandboxRunnable(): Capability {
  if (sandboxProbe) return sandboxProbe;
  sandboxProbe = probeSandbox();
  return sandboxProbe;
}

function probeSandbox(): Capability {
  const version = spawnSync('docker', ['version', '--format', '{{.Server.Version}}'], {
    encoding: 'utf8',
    timeout: 20_000,
  });
  if (version.status !== 0) {
    return { ok: false, reason: `no docker daemon: ${firstLine(version.stderr ?? version.error?.message ?? '')}` };
  }

  const listed = spawnSync('docker', ['images', '--format', '{{.Repository}}:{{.Tag}}'], {
    encoding: 'utf8',
    timeout: 20_000,
  });
  const images = (listed.stdout ?? '')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  const usable = images.map((image) => ({ image, command: exitZeroCommand(image) })).find((one) => one.command);
  if (!usable?.command) return { ok: true };

  const run = spawnSync(
    'docker',
    [
      'run',
      '--rm',
      '--network',
      'none',
      '--memory',
      '64m',
      '--cpus',
      '1',
      '--pids-limit',
      '32',
      usable.image,
      ...usable.command,
    ],
    { encoding: 'utf8', timeout: 60_000 },
  );
  if (run.status === 0) return { ok: true };
  const complaint = `${run.stderr ?? ''}\n${run.stdout ?? ''}`;
  return { ok: false, reason: `docker refused a limited container: ${firstLine(complaint)}` };
}
