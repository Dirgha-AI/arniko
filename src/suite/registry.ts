/**
 * The suite registry: every security capability Arniko fronts, and how to
 * reach it.
 *
 * Arniko is the umbrella (decision 0042). Scanning and dynamic engagement run
 * in this process; the policy gate, the witness verifier, the decision model,
 * authority bounds and the lab are separate packages reached as child
 * processes. This file is the one list of them, so `arniko suite` cannot
 * disagree with the docs about what exists.
 *
 * A module that is not installed is reported, never silently skipped, and a
 * command that needs it refuses with a named reason rather than running
 * half-configured.
 */

export type SuiteModuleKind = 'in-process' | 'binary' | 'python-package';

export interface ProbeResult {
  readonly available: boolean;
  readonly version?: string;
  /** Why it is unavailable, or what is wrong with the one that is. Never empty when unavailable. */
  readonly reason?: string;
}

export interface ProbeEnvironment {
  readonly exec: (
    file: string,
    args: readonly string[],
  ) => Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }>;
  readonly platform: NodeJS.Platform;
}

export type Probe = (env: ProbeEnvironment) => Promise<ProbeResult>;

export interface SuiteModule {
  /** Stable id, used in `--json` and tests. */
  readonly id: string;
  /** The Arniko command that reaches it. */
  readonly command: string;
  /** The package that backs it. */
  readonly packageName: string;
  readonly kind: SuiteModuleKind;
  /** A required module makes `suite doctor` exit 1 when it is missing. */
  readonly required: boolean;
  readonly probe: Probe;
  /** One line a user can paste. */
  readonly install: string;
  /** What its absence changes, stated plainly. */
  readonly ifMissing: string;
}

const available = (version?: string): ProbeResult =>
  version ? { available: true, version } : { available: true };

/** Parse a version out of `tool --version` output, first dotted number wins. */
export function versionFrom(text: string): string | undefined {
  return /(\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?)/.exec(text)?.[1];
}

/** A binary on PATH that answers `--version` (or any probe argv) with exit 0. */
export function binaryProbe(file: string, args: readonly string[] = ['--version']): Probe {
  return async (env) => {
    try {
      const result = await env.exec(file, args);
      if (result.code !== 0) {
        return {
          available: false,
          reason: `${file} exited ${result.code}: ${(result.stderr || result.stdout).trim().slice(0, 160) || 'no output'}`,
        };
      }
      return available(versionFrom(result.stdout) ?? versionFrom(result.stderr));
    } catch (error) {
      const code = (error as { code?: string }).code;
      return {
        available: false,
        reason:
          code === 'ENOENT'
            ? `${file} is not on PATH`
            : `${file} could not be started: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
  };
}

/**
 * A Python distribution, probed with `pip show` so the answer is the installed
 * distribution name, not an import guess.
 *
 * `legacyName` is the name that must be retired (decision 0042: the decision
 * model currently claims `arniko`). When only the legacy name is installed the
 * module is reported available with a rename warning, because it works but its
 * name collides with the umbrella.
 */
export function pythonPackageProbe(name: string, legacyName?: string): Probe {
  const show = async (env: ProbeEnvironment, pkg: string): Promise<string | null> => {
    try {
      const result = await env.exec('python', ['-m', 'pip', 'show', pkg]);
      if (result.code !== 0) return null;
      return /^Version:\s*(.+)$/m.exec(result.stdout)?.[1]?.trim() ?? 'unknown';
    } catch {
      return null;
    }
  };
  return async (env) => {
    const current = await show(env, name);
    if (current) return available(current);
    if (legacyName) {
      const legacy = await show(env, legacyName);
      if (legacy) {
        return {
          available: true,
          version: legacy,
          reason: `installed under the legacy name '${legacyName}' - rename to '${name}' before publishing (decision 0042)`,
        };
      }
    }
    return { available: false, reason: `python package '${name}' is not installed` };
  };
}

/** The module map of decision 0042. */
export const SUITE_MODULES: readonly SuiteModule[] = [
  {
    id: 'scan',
    command: 'arniko scan',
    packageName: '@dirgha/arniko',
    kind: 'in-process',
    required: true,
    probe: async () => available(),
    install: 'npm install -g @dirgha/arniko',
    ifMissing: 'nothing works: it is this binary',
  },
  {
    id: 'engage',
    command: 'arniko engage',
    packageName: '@dirgha/arniko',
    kind: 'in-process',
    required: true,
    probe: async () => available(),
    install: 'npm install -g @dirgha/arniko',
    ifMissing: 'no dynamic engagement against a live target',
  },
  {
    id: 'gate',
    command: 'arniko gate',
    packageName: 'lokahi',
    kind: 'binary',
    required: false,
    probe: binaryProbe('lokahi'),
    install: 'pip install lokahi',
    ifMissing: 'policy decisions are unavailable and `arniko gate` refuses (exit 2) rather than running ungated',
  },
  {
    id: 'witness',
    command: 'arniko witness',
    packageName: 'hetu',
    kind: 'binary',
    required: false,
    probe: binaryProbe('hetu'),
    install: 'see the Hetu release page for your platform',
    ifMissing: 'receipts still verify in-process; the independent verifier is unavailable',
  },
  {
    id: 'decide',
    command: 'arniko decide',
    packageName: 'arniko-ddm',
    kind: 'python-package',
    required: false,
    probe: pythonPackageProbe('arniko-ddm', 'arniko'),
    install: 'pip install arniko-ddm',
    ifMissing: 'no model-assisted decision; Lokahi policy still decides',
  },
  {
    id: 'bounds',
    command: 'arniko bounds',
    packageName: 'authority-bounds',
    kind: 'python-package',
    required: false,
    probe: pythonPackageProbe('authority-bounds', 'authority_labs'),
    install: 'pip install authority-bounds',
    ifMissing: 'no identifiability or differential-bound analysis',
  },
  {
    id: 'lab',
    command: 'arniko lab',
    packageName: '@dirgha/lab-sdk',
    kind: 'binary',
    required: false,
    probe: binaryProbe('dirgha', ['lab', '--help']),
    install: 'npm install -g @dirgha/lab-sdk',
    ifMissing: 'no simulation or campaign work through Arniko',
  },
];

/** Modules with one id, or an error naming the duplicate. */
export function moduleById(id: string): SuiteModule | undefined {
  return SUITE_MODULES.find((module) => module.id === id);
}
