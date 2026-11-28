/**
 * Loads the native CSAF 2.0 VEX addon (`crates/arniko-vex-node`) and nothing else.
 *
 * The addon is optional at runtime. When it is not built, `loadVexAddon` returns a status
 * object that names the file it looked for and the command that builds it, and every VEX API
 * turns that into a thrown `VexEngineUnavailableError`. There is no fallback implementation:
 * a JavaScript stand-in could return a document that looks signed while proving nothing, and
 * returning an unsigned or empty document instead of failing is the failure mode this module
 * exists to prevent.
 */
import { existsSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { VexEngineInfo, VexEngineStatus } from './types.js';

export interface NativeVexAddon {
  generateVex(inputJson: string): string;
  verifyVex(documentJson: string): string;
  engineInfo(): string;
}

export const VEX_ENGINE_UNAVAILABLE = 'ARNIKO_VEX_ENGINE_UNAVAILABLE';

export class VexEngineUnavailableError extends Error {
  readonly code = VEX_ENGINE_UNAVAILABLE;
  readonly missing: string;
  readonly hint: string;

  constructor(status: Extract<VexEngineStatus, { available: false }>) {
    super(
      `The native CSAF 2.0 VEX engine is not available: ${status.reason}. ` +
        `Looked for ${status.missing}. ${status.hint}`
    );
    this.name = 'VexEngineUnavailableError';
    this.missing = status.missing;
    this.hint = status.hint;
  }
}

const BUILD_HINT =
  'Run `pnpm build:native` on a machine with cargo (it builds crates/arniko-vex-node for the host ' +
  'platform into native/), or set ARNIKO_VEX_NATIVE_PATH to a built addon.';

/** `native/` sits beside `dist/` and beside `src/`, so this resolves from either. */
const NATIVE_DIR = fileURLToPath(new URL('../../native/', import.meta.url));

function hostPlatformSuffix(): string | null {
  const { platform, arch, report } = process;
  if (platform === 'linux') {
    const glibc = (report?.getReport() as { header?: { glibcVersionRuntime?: string } } | undefined)?.header
      ?.glibcVersionRuntime;
    const abi = glibc ? 'gnu' : 'musl';
    return arch === 'x64' || arch === 'arm64' ? `linux-${arch}-${abi}` : null;
  }
  if (platform === 'darwin') return arch === 'x64' || arch === 'arm64' ? `darwin-${arch}` : null;
  if (platform === 'win32') return arch === 'x64' || arch === 'arm64' ? `win32-${arch}-msvc` : null;
  return null;
}

function candidates(): string[] {
  const explicit = process.env.ARNIKO_VEX_NATIVE_PATH;
  // Absolute before it is checked or required: `existsSync` would resolve a relative override
  // against the working directory and `require` against this module, so a correct path would
  // fail to load.
  if (explicit && explicit.trim() !== '') return [resolve(explicit)];

  const suffix = hostPlatformSuffix();
  const preferred = suffix ? [join(NATIVE_DIR, `arniko-vex.${suffix}.node`)] : [];
  if (!existsSync(NATIVE_DIR)) return preferred;

  // A build for another platform can still be dropped here by hand; try it rather than
  // reporting the engine missing. A wrong-ABI file fails to load and says so.
  const anyBuilt = readdirSync(NATIVE_DIR)
    .filter((name) => name.startsWith('arniko-vex.') && name.endsWith('.node'))
    .map((name) => join(NATIVE_DIR, name));
  return [...preferred, ...anyBuilt.filter((path) => !preferred.includes(path))];
}

function readEngineInfo(addon: NativeVexAddon): VexEngineInfo {
  return JSON.parse(addon.engineInfo()) as VexEngineInfo;
}

type LoadedAddon = Extract<VexEngineStatus, { available: true }>;
type MissingAddon = Extract<VexEngineStatus, { available: false }>;
type Resolution = ({ addon: NativeVexAddon } & LoadedAddon) | MissingAddon;

let resolution: Resolution | null = null;

function resolveAddon(): Resolution {
  if (resolution) return resolution;

  const expected = candidates();
  const require = createRequire(import.meta.url);
  const failures: string[] = [];

  for (const candidate of expected) {
    if (!existsSync(candidate)) {
      failures.push(`${candidate} does not exist`);
      continue;
    }
    try {
      const addon = require(candidate) as Partial<NativeVexAddon>;
      if (
        typeof addon.generateVex !== 'function' ||
        typeof addon.verifyVex !== 'function' ||
        typeof addon.engineInfo !== 'function'
      ) {
        failures.push(`${candidate} does not export generateVex/verifyVex/engineInfo`);
        continue;
      }
      const loaded = addon as NativeVexAddon;
      resolution = { addon: loaded, available: true, path: candidate, engine: readEngineInfo(loaded) };
      return resolution;
    } catch (error) {
      failures.push(`${candidate} failed to load (${(error as Error).message})`);
    }
  }

  const missing = expected[0] ?? join(NATIVE_DIR, 'arniko-vex.<platform>.node');
  resolution = {
    available: false,
    code: VEX_ENGINE_UNAVAILABLE,
    missing,
    reason: failures.length > 0 ? failures.join('; ') : 'no native addon for this platform was found',
    hint: BUILD_HINT,
  };
  return resolution;
}

/** Load the addon, or say precisely why it is not there. Never throws. */
export function loadVexAddon(): VexEngineStatus {
  const loaded = resolveAddon();
  // The addon handle stays internal: a caller gets the path and identity, never the module.
  if (!loaded.available) return loaded;
  return { available: true, path: loaded.path, engine: loaded.engine };
}

/** The addon, or the typed error explaining why there is none. */
export function requireVexAddon(): NativeVexAddon {
  const loaded = resolveAddon();
  if (!loaded.available) throw new VexEngineUnavailableError(loaded);
  return loaded.addon;
}
