/**
 * The judgement protocol: one run, every judge, one verdict.
 *
 * Zero model judges is a supported configuration, not a degraded mode. J0 runs
 * either way, the resolution rules are the same, and the only thing that
 * changes is that `judgement.model` reports `none` and `engine.judges` lists a
 * single entry. That property is what `tests/contract/model-swap.test.ts`
 * asserts with two judge sets that disagree with each other.
 *
 * A model judge that throws is recorded as failed rather than omitted: the
 * contract treats an unrecorded judge as a lie by omission, the same way it
 * treats an unrecorded scanner.
 */

import type { BinderSummary, JudgeSummary } from '../contract/types.js';
import { binderSummary, type Binder } from './binder.js';
import { DeterministicJudge } from './j0.js';
import { resolveJudgement, type ModelRun, type Resolution } from './resolver.js';
import {
  unavailableReachability,
  type Judge,
  type JudgeInput,
  type ReachabilityProvider,
  type ReachabilityResult,
} from './types.js';

/** Why the default provider refuses: the graph spike has not landed. */
export const GRAPH_NOT_AVAILABLE = 'graph_analysis_unavailable';

export interface ProtocolOptions {
  /** The code graph, through the seam the graph spike fills. Defaults to a refusal. */
  reachability?: ReachabilityProvider;
  /**
   * Model judges. Empty by default: nothing in this repository talks to a
   * model, and the protocol is complete without one.
   */
  judges?: Judge[];
  /**
   * Binders, which propose call edges for unresolved call sites. They are not
   * judges and their proposals never become verdicts; this records which were
   * configured so a document with no inferable route can say why.
   */
  binders?: Binder[];
}

export class JudgementProtocol {
  private readonly reachability: ReachabilityProvider;
  private readonly deterministic: DeterministicJudge;
  private readonly models: Judge[];
  private readonly binders: Binder[];

  constructor(options: ProtocolOptions = {}) {
    this.reachability = options.reachability ?? unavailableReachability(GRAPH_NOT_AVAILABLE);
    this.deterministic = new DeterministicJudge(this.reachability);
    this.models = [...(options.judges ?? [])].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    this.binders = [...(options.binders ?? [])].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  }

  /** Every judge registered for this run: J0, then models by id. */
  get judges(): Judge[] {
    return [this.deterministic, ...this.models];
  }

  /** The provenance entry for each judge: what ran, at which version, against which prompt. */
  summary(): JudgeSummary[] {
    return this.judges.map((judge) => ({
      id: judge.id,
      kind: judge.kind,
      version: judge.version,
      promptHash: judge.promptHash,
    }));
  }

  /** The provenance entry for each binder: who proposed edges for this run. */
  binderSummary(): BinderSummary[] {
    return this.binders.map(binderSummary);
  }

  async judge(input: JudgeInput): Promise<Resolution> {
    const probe = await this.probe(input);
    const models = await this.runModels(input);
    return resolveJudgement(input, probe, models, { j0Version: this.deterministic.version });
  }

  /**
   * The graph's answer. A provider that errors is treated as a provider that
   * did not run, never as a provider that found nothing: an error must not
   * become the absence of a path.
   */
  private async probe(input: JudgeInput): Promise<ReachabilityResult> {
    try {
      return await this.reachability.probe({
        findingId: input.findingId,
        scanner: input.scanner,
        rule: input.rule,
        file: input.location?.file ?? null,
        line: input.location?.line ?? null,
        title: input.title,
      });
    } catch (error) {
      return {
        status: 'unavailable',
        reason: `reachability_error:${error instanceof Error ? error.message : String(error)}`,
        attempted: true,
      };
    }
  }

  private async runModels(input: JudgeInput): Promise<ModelRun[]> {
    return Promise.all(
      this.models.map(async (judge): Promise<ModelRun> => {
        const handle = { id: judge.id, version: judge.version, promptHash: judge.promptHash };
        try {
          return { judge: handle, verdict: await judge.judge(input) };
        } catch (error) {
          return {
            judge: handle,
            verdict: null,
            failure: error instanceof Error ? error.message : String(error),
          };
        }
      }),
    );
  }
}
