/**
 * Select a local Git comparison without guessing which revision a baseline is.
 * Automatic selection is a checked merge base, not a synonym for a branch tip.
 */
import { execFileSync } from 'node:child_process';

export type CiGitRunner = (...args: string[]) => string;

export type CiBaselineSelection =
  | { kind: 'head-only'; head: string; reason: 'disabled' | 'no-baseline' }
  | { kind: 'comparison'; revision: string; head: string; mode: 'explicit'; source: 'flag' | 'environment' }
  | { kind: 'comparison'; revision: 'auto'; head: string; mode: 'auto'; source: 'flag' | 'environment' | 'ref-flag' | 'ref-environment' | 'pull-request'; base: string };

export type ResolvedCiBaseline =
  | { kind: 'head-only'; head: string; reason: 'disabled' | 'no-baseline' }
  | { kind: 'comparison'; base: string; head: string; mode: 'explicit'; source: 'flag' | 'environment' }
  | { kind: 'comparison'; base: string; head: string; mode: 'auto'; source: 'flag' | 'environment' | 'ref-flag' | 'ref-environment' | 'pull-request'; sourceRef: string; baseRevision: string };

/** Discovery keeps its suppressed comparison error instead of looking like a clean PR comparison. */
export type CiHeadOnlyDiscovery = { kind: 'head-only'; head: string; reason: 'disabled' | 'no-baseline'; error?: string };

export type CiBaselineResolution = Exclude<ResolvedCiBaseline, { kind: 'head-only' }>;
export interface BaselineSelectionOptions {
  baselineCommit?: string | null;
  baselineRef?: string | null;
  noBaselineCommit?: boolean;
  head?: string | null;
  environment?: NodeJS.ProcessEnv;
  pr?: { base: string | undefined; event: string | undefined };
}

export class BaselineError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BaselineError';
  }
}

export class BaselineSelectionError extends BaselineError {
  constructor(message: string) {
    super(message);
    this.name = 'BaselineSelectionError';
  }
}

/** Selection problems are usage errors, not failures a user may suppress into discovery. */
export function selectCiBaseline(options: BaselineSelectionOptions): CiBaselineSelection {
  try {
    return selectCiBaselineImpl(options);
  } catch (error) {
    if (error instanceof BaselineError) throw new BaselineSelectionError(error.message);
    throw error;
  }
}

/** Explicit commit > explicit ref > commit environment > ref environment > PR default. */
function selectCiBaselineImpl(options: BaselineSelectionOptions): CiBaselineSelection {
  const head = options.head ?? 'HEAD';
  if (options.noBaselineCommit) {
    if (options.baselineCommit != null || options.baselineRef != null) {
      throw new BaselineError('--no-baseline-commit conflicts with a named baseline');
    }
    return { kind: 'head-only', head, reason: 'disabled' };
  }
  const flag = options.baselineCommit;
  const refFlag = options.baselineRef;
  if (flag != null && refFlag != null) {
    throw new BaselineError('--baseline-ref and --baseline-commit are mutually exclusive; choose one');
  }
  if (flag != null && flag.trim() === '') throw new BaselineError('--baseline-commit must name a Git revision or auto');
  if (refFlag != null && refFlag.trim() === '') throw new BaselineError('--baseline-ref must name a Git ref');
  const configured = flag ?? options.environment?.ARNIKO_BASELINE_COMMIT ?? options.environment?.SEMGREP_BASELINE_COMMIT;
  const source = flag != null ? ('flag' as const) : ('environment' as const);
  const eventBase = (options.pr?.event === 'pull_request' || options.pr?.event === 'pull_request_target')
    && options.pr.base?.trim() ? options.pr.base : undefined;
  // Any flag wins over an environment value of the other baseline kind.
  if (refFlag != null && flag == null) {
    if (refFlag.trim() === 'auto') {
      if (!eventBase) throw new BaselineError('--baseline-ref auto requires a pull-request event with a named base branch');
      return { kind: 'comparison', revision: 'auto', head, mode: 'auto', source: 'ref-flag', base: eventBase };
    }
    return { kind: 'comparison', revision: 'auto', head, mode: 'auto', source: 'ref-flag', base: refFlag.trim() };
  }
  if (configured != null) {
    const revision = configured.trim();
    if (revision === '') throw new BaselineError('the baseline commit environment value must not be whitespace');
    if (revision === 'auto') {
      const base = refFlag ?? eventBase;
      if (!base) throw new BaselineError('baseline auto requires --baseline-ref or a pull-request event with a base branch');
      return { kind: 'comparison', revision, head, mode: 'auto', source, base };
    }
    return { kind: 'comparison', revision, head, mode: 'explicit', source };
  }
  if (refFlag != null) {
    return { kind: 'comparison', revision: 'auto', head, mode: 'auto', source: 'ref-flag', base: refFlag.trim() };
  }
  const reference = options.environment?.ARNIKO_BASELINE_REF ?? options.environment?.SEMGREP_BASELINE_REF;
  if (reference != null) {
    if (reference.trim() === '') throw new BaselineError('the baseline ref environment value must not be whitespace');
    return { kind: 'comparison', revision: 'auto', head, mode: 'auto', source: 'ref-environment', base: reference.trim() };
  }
  if (eventBase) {
    return { kind: 'comparison', revision: 'auto', head, mode: 'auto', source: 'pull-request', base: eventBase };
  }
  if (options.pr?.event === 'pull_request' || options.pr?.event === 'pull_request_target') {
    throw new BaselineError('pull-request Git context has no base branch; set GITHUB_BASE_REF or pass --baseline-ref');
  }
  return { kind: 'head-only', head, reason: 'no-baseline' };
}

const executeGit = (repo: string): CiGitRunner => {
  return (...args) => {
    try {
      return execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (error) {
      const detail = (error as { stderr?: string | Buffer })?.stderr;
      const exitStatus = (error as { status?: unknown })?.status;
      throw Object.assign(new BaselineError(`git ${args.join(' ')} failed: ${String(detail || error).trim()}`), { exitStatus });
    }
  };
};

function revision(value: string): string {
  if (!/^[0-9a-f]{40,64}$/i.test(value)) {
    throw new BaselineError(`Git did not return one commit ID; received ${JSON.stringify(value)}`);
  }
  return value.toLowerCase();
}

function commit(_repo: string, ref: string, git: CiGitRunner): string {
  if (!ref.trim() || ref.startsWith('-') || /[\s\0-\x1f]/.test(ref)) {
    throw new BaselineError(`invalid Git revision ${JSON.stringify(ref)}`);
  }
  try {
    return revision(git('rev-parse', '--verify', `${ref}^{commit}`).trim());
  } catch (error) {
    if (error instanceof BaselineError) throw error;
    throw new BaselineError(`could not resolve revision ${JSON.stringify(ref)}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/** Prefer a verified event remote branch; only its confirmed absence permits an offline fallback. */
function automaticBase(repo: string, base: string, git: CiGitRunner): string {
  const remote = `refs/remotes/origin/${base}`;
  try {
    git('show-ref', '--verify', '--quiet', remote);
  } catch (error) {
    // Exit 1 from show-ref --verify confirms absence. Any other read failure
    // is preserved, rather than selecting a local branch with the same name.
    const exitStatus = error instanceof BaselineError
      ? (error as Error & { exitStatus?: unknown }).exitStatus
      : (error as { status?: unknown })?.status;
    if (exitStatus !== 1) throw error;
    try {
      return commit(repo, base, git);
    } catch (error) {
      throw new BaselineError(`pull-request base ${JSON.stringify(base)} is not an available commit: ${String(error)}`);
    }
  }
  // An existing ref that cannot be read or resolved fails; it cannot fall back.
  return commit(repo, remote, git);
}

/** Resolve a revision or merge base and prove its ancestry before scanning. */
export function resolveCiBaseline(
  repo: string,
  selection: Exclude<CiBaselineSelection, { kind: 'head-only' }>,
  runGit?: CiGitRunner,
): CiBaselineResolution {
  const git = runGit ?? executeGit(repo);
  const head = commit(repo, selection.head, git);
  if (selection.mode === 'explicit') {
    return { kind: 'comparison', base: commit(repo, selection.revision, git), head, mode: 'explicit', source: selection.source };
  }
  const base = automaticBase(repo, selection.base, git);
  let bases: string;
  try {
    bases = git('merge-base', '--all', base, head).trim();
  } catch (error) {
    throw new BaselineError(`git merge-base could not compare ${base} and ${head}: ${String(error)}`);
  }
  const candidates = bases.split(/\r?\n/).filter(Boolean).map(revision);
  if (candidates.length !== 1) {
    throw new BaselineError(`git merge-base found ${candidates.length === 0 ? 'no common ancestor' : 'multiple merge bases'} for ${base} and ${head}; fetch full history or name an explicit baseline`);
  }
  const fork = candidates[0] as string;
  for (const tip of [base, head]) {
    try {
      git('merge-base', '--is-ancestor', fork, tip);
    } catch (error) {
      throw new BaselineError(`automatic baseline ${fork} is not a verified ancestor of ${tip}: ${String(error)}`);
    }
  }
  return { kind: 'comparison', base: fork, head, mode: 'auto', source: selection.source, sourceRef: selection.base, baseRevision: base };
}
