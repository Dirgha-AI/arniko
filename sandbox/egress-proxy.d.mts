/**
 * Types for `egress-proxy.mjs`. The predicate is the frozen contract from
 * `src/scope/types.ts`; the extra `context` argument is the loosely-typed
 * seam documented in the `.mjs` (stage, and the name a resolved address came
 * from), which a single-argument predicate simply ignores.
 */
import type { Server } from 'node:http';
import type { ScopeRequest, ScopeVerdict } from '../src/scope/types.js';

export interface ScopeJudgementContext {
  readonly stage: 'host' | 'resolved-ip';
  readonly resolvedFrom: string | null;
}

export type InScopePredicate = (
  request: ScopeRequest,
  context?: ScopeJudgementContext,
) => ScopeVerdict | Promise<ScopeVerdict>;

export interface EgressProxyOptions {
  inScope?: InScopePredicate | null;
  lookup?: (hostname: string) => Promise<{ address: string; family?: number } | string>;
  logger?: (line: string) => void;
  logAllow?: boolean;
}

export const HEALTH_PATH: string;

export function createEgressProxy(options?: EgressProxyOptions): Server;

export function createEnvPredicate(options?: {
  allowHosts?: string | readonly string[];
  allowCidrs?: string | readonly string[];
}): InScopePredicate;

export function ipInCidr(ip: string, cidr: string): boolean;

export function isPublicIp(ip: string): boolean;

export function main(): Server;
