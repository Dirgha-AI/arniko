import { CiUsageError } from '../ci/types.js';
import { resolveCiBaseline, selectCiBaseline, BaselineError, BaselineSelectionError, type CiHeadOnlyDiscovery } from '../ci/baseline.js';
import type { ResolvedCiBaseline, CiBaselineSelection } from '../ci/baseline.js';

export interface CiInvocation {
  sides: { base: string; head: string };
  baseline: ResolvedCiBaseline | null;
  label: string;
  discovery: boolean;
}
export interface CiParsedBaseline {
  base: string | null;
  head: string | null;
  baselineCommit: string | null;
  baselineRef: string | null;
  noBaselineCommit: boolean;
}

/** An explicit pair is a full-tree comparison, never a baseline trigger. */
export function explicitTreeInvocation(args: CiParsedBaseline): CiInvocation {
  if (!args.base || !args.head) {
    throw new CiUsageError('arniko ci --base/--head needs both <ref|dir> values; baseline triggers are separate');
  }
  return {
    sides: { base: args.base, head: args.head }, baseline: null,
    label: `${args.base} and ${args.head}`, discovery: false,
  };
}

export function discoveryInvocation(root: string, head: string | null, error?: string): CiInvocation {
  const revision = head ?? root;
  const baseline: CiHeadOnlyDiscovery | null = error
    ? { kind: 'head-only', head: revision, reason: 'disabled', error }
    : null;
  return {
    sides: { base: revision, head: revision }, baseline,
    label: 'the current revision (head-only discovery)', discovery: true,
  };
}

/** The explicit fail-open switch falls back to named head-only discovery. */
export function baselineInvocation(
  args: CiParsedBaseline,
  root: string,
  failOpen: boolean,
  context: { environment?: NodeJS.ProcessEnv; runner?: import('../ci/baseline.js').CiGitRunner } = {},
): CiInvocation {
  if (args.baselineRef !== null && args.baselineCommit !== null) {
    throw new CiUsageError('--baseline-ref and --baseline-commit are distinct; choose one baseline selection');
  }
  const environment = context.environment ?? process.env;
  const hasPullRequest = ['pull_request', 'pull_request_target'].includes(environment.GITHUB_EVENT_NAME ?? '') &&
    Boolean(args.base?.trim() || environment.GITHUB_BASE_REF?.trim());
  const hasNativeSelection = args.baselineRef !== null || args.baselineCommit !== null ||
    Boolean(environment.ARNIKO_BASELINE_REF?.trim() || environment.ARNIKO_BASELINE_COMMIT?.trim() ||
      environment.SEMGREP_BASELINE_COMMIT?.trim());
  if (!args.noBaselineCommit && !hasNativeSelection && !hasPullRequest) {
    throw new CiUsageError(
      'arniko ci has no baseline selected: pass both --base and --head, --baseline-ref, ' +
      '--baseline-commit, a pull-request event, or the explicit --no-baseline-commit opt-out',
    );
  }
  const select = (): CiInvocation => {
    const selection: CiBaselineSelection = selectCiBaseline({
      baselineRef: args.baselineRef, baselineCommit: args.baselineCommit,
      noBaselineCommit: args.noBaselineCommit, environment: context.environment ?? process.env, head: args.head,
      pr: {
        event: environment.GITHUB_EVENT_NAME,
        base: args.base ?? environment.GITHUB_BASE_REF,
      },
    });
    if (selection.kind === 'head-only') return discoveryInvocation(root, args.head);
    const baseline = resolveCiBaseline(root, selection, context.runner);
    return {
      sides: { base: baseline.base, head: baseline.head }, baseline,
      label: `${selection.mode === 'explicit' ? 'commit' : 'fork-point'} baseline ${baseline.base} against ${baseline.head}`,
      discovery: false,
    };
  };
  try {
    return select();
  } catch (error) {
    if (args.noBaselineCommit && (args.baselineRef !== null || args.baselineCommit !== null)) {
      throw new CiUsageError('--no-baseline-commit cannot be combined with --baseline-ref or --baseline-commit');
    }
    if (error instanceof CiUsageError || error instanceof BaselineSelectionError || !(error instanceof BaselineError) || !failOpen) throw error;
    console.error(`Suppressed baseline-comparison error (--suppress-errors): ${error instanceof Error ? error.message : String(error)}`);
    console.error('This is head-only discovery, not a two-sided comparison or a claim of no introduced findings.');
    return discoveryInvocation(root, args.head, `Suppressed baseline-comparison error: ${error instanceof Error ? error.message : String(error)}`);
  }
}
