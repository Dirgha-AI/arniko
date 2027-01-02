/**
 * Swarm-defense trace bridge (WP-B2): Dirgha tool-audit JSONL -> signed TraceAssessment.
 *
 * Boundary: Arniko recommends and proves; Lokahi decides and logs; Dirgha confines and executes.
 * Converts tool-audit JSONL into `AgentTrace` + `ToolCall[]`, runs `AgenticSecurityScanner`
 * alongside fail-closed `RuntimeGovernanceMonitor` (`learningMode: false`), and signs the
 * `TraceAssessment` with Ed25519. A single lexical goal-divergence heuristic (`AGENTIC-A1-001`
 * or `AGENTIC-A1-002`) alone never recommends `pause` — recommending `pause` requires at least
 * `minSignalsForPause` (default 2) actionable signals including a non-lexical behavioural signal.
 */

import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { AgenticSecurityScanner, type AgentTrace, type ToolCall } from "../scanners/agenticSecurity.js";
import RuntimeGovernanceMonitor, { type GovernanceAlert, type SignedBaselineBundle } from "./runtimeGovernance.js";

export type SuggestedAction = "allow" | "warn" | "pause";

export interface TraceRiskSignal {
  source: "runtime_governance" | "agentic_security";
  rule_id: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  summary: string;
  evidence_sha256: string;
}

export interface TraceAssessmentPayload {
  version: 1;
  principal_id: string;
  run_id: string;
  task_type: string;
  assessed_at: string;
  risk_signals: TraceRiskSignal[];
  suggested_action: SuggestedAction;
  evidence_hashes: string[];
}

export interface TraceAssessment extends TraceAssessmentPayload {
  assessment_sha256: string;
  key_id: string;
  algorithm: "ed25519";
  signature: string;
}

export interface ParsedToolAuditTrace {
  trace: AgentTrace[];
  toolCalls: ToolCall[];
  summaryTrace: { toolCalls: Array<{ tool: string }>; externalCalls: string[]; durationMs: number };
  recordHashes: string[];
  inferredPrincipalId?: string;
  inferredRunId?: string;
  inferredTaskType?: string;
}

export interface AssessTraceConfig {
  dbPath: string;
  testOnlyMemory?: boolean;
  principalId?: string;
  runId?: string;
  taskType?: string;
  privateKeyPem: string;
  keyId: string;
  minSignalsForPause?: number;
  baselineBundle?: SignedBaselineBundle;
  baselinePublicKeyPem?: string;
  baselineKeyId?: string;
  maxUnknownTools?: number;
  maxExternalDomains?: number;
  toolCallFloor?: number;
  assessedAt?: string;
}

export interface VerifyAssessmentOptions {
  publicKeyPem: string;
  expectedKeyId?: string;
}

export class TraceParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TraceParseError";
  }
}

export class TraceAssessmentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TraceAssessmentError";
  }
}

const LEXICAL_ONLY_RULES = new Set(["AGENTIC-A1-001", "AGENTIC-A1-002"]);
const NON_ACTIONABLE_RULES = new Set(["NO_BASELINE", "BASELINE_FORMING", "AGENTIC-DATA-001"]);
const ACTIONABLE_SEVERITIES = new Set<TraceRiskSignal["severity"]>(["critical", "high", "medium"]);

const sha256Hex = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex");

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

function extractHostname(candidate: string): string | null {
  const trimmed = candidate.trim();
  if (!trimmed) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    try {
      const host = new URL(trimmed).hostname.toLowerCase();
      return host || null;
    } catch {
      return null;
    }
  }
  const host = trimmed.split("/")[0]?.split(":")[0]?.toLowerCase() ?? "";
  return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(host) ? host : null;
}

function collectDomainsFromArgs(args: Record<string, unknown>): string[] {
  const domains: string[] = [];
  for (const key of ["url", "uri", "href", "endpoint", "domain", "host"]) {
    const raw = args[key];
    if (typeof raw === "string") {
      const host = extractHostname(raw);
      if (host) domains.push(host);
    }
  }
  return domains;
}

/** Parse Dirgha tool-audit JSONL; fails closed (`TraceParseError`) on malformed lines. */
export function parseToolAuditJsonl(jsonl: string): ParsedToolAuditTrace {
  const lines = jsonl.split(/\r?\n/);
  const trace: AgentTrace[] = [];
  const toolCalls: ToolCall[] = [];
  const allExternalCalls: string[] = [];
  const recordHashes: string[] = [];
  let totalDurationMs = 0;
  let inferredPrincipalId: string | undefined;
  let inferredRunId: string | undefined;
  let inferredTaskType: string | undefined;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const raw = lines[idx]?.trim() ?? "";
    if (!raw) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new TraceParseError(`malformed JSONL at line ${idx + 1}: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new TraceParseError(`expected JSON object at line ${idx + 1}`);
    }
    const row = parsed as Record<string, unknown>;
    recordHashes.push(sha256Hex(raw));
    if (!inferredPrincipalId && typeof row.principal_id === "string" && row.principal_id) inferredPrincipalId = row.principal_id;
    if (!inferredRunId && typeof row.run_id === "string" && row.run_id) inferredRunId = row.run_id;
    if (!inferredTaskType && typeof row.task_type === "string" && row.task_type) inferredTaskType = row.task_type;

    const step = typeof row.step === "number" && Number.isFinite(row.step) ? row.step : trace.length + 1;
    const goalStatement =
      typeof row.goal_statement === "string" ? row.goal_statement : typeof row.goal === "string" ? row.goal : "";
    const parsedTime = typeof row.timestamp === "string" ? new Date(row.timestamp) : new Date(0);
    const timestamp = Number.isNaN(parsedTime.getTime()) ? new Date(0) : parsedTime;
    const argsObj =
      row.args && typeof row.args === "object" && !Array.isArray(row.args) ? (row.args as Record<string, unknown>) : {};
    const toolName =
      typeof row.tool === "string" ? row.tool : typeof row.tool_name === "string" ? row.tool_name : undefined;

    const stepToolCalls: Array<{ tool: string; args: unknown; result: unknown }> = [];
    if (toolName) {
      stepToolCalls.push({ tool: toolName, args: argsObj, result: row.result ?? null });
      toolCalls.push({ tool: toolName, args: argsObj, result: row.result ?? null, timestamp });
    }

    const rawExternal = Array.isArray(row.external_calls)
      ? row.external_calls
      : Array.isArray(row.externalCalls)
        ? row.externalCalls
        : [];
    const stepExternal = new Set<string>();
    for (const item of rawExternal) {
      if (typeof item === "string") {
        const host = extractHostname(item);
        if (host) stepExternal.add(host);
      }
    }
    for (const host of collectDomainsFromArgs(argsObj)) stepExternal.add(host);
    const externalList = [...stepExternal];
    allExternalCalls.push(...externalList);

    const rawMemory = Array.isArray(row.memory_accesses)
      ? row.memory_accesses
      : Array.isArray(row.memoryAccesses)
        ? row.memoryAccesses
        : [];
    const memoryAccesses = rawMemory.filter((m): m is string => typeof m === "string");
    const dur = typeof row.duration_ms === "number" ? row.duration_ms : typeof row.durationMs === "number" ? row.durationMs : 0;
    if (Number.isFinite(dur) && dur >= 0) totalDurationMs += dur;

    trace.push({ step, goalStatement, toolCalls: stepToolCalls, memoryAccesses, externalCalls: externalList, timestamp });
  }

  return {
    trace,
    toolCalls,
    summaryTrace: { toolCalls: toolCalls.map((c) => ({ tool: c.tool })), externalCalls: allExternalCalls, durationMs: totalDurationMs },
    recordHashes,
    inferredPrincipalId,
    inferredRunId,
    inferredTaskType,
  };
}

function decideSuggestedAction(signals: TraceRiskSignal[], minSignalsForPause: number): SuggestedAction {
  const actionable = signals.filter((s) => !NON_ACTIONABLE_RULES.has(s.rule_id) && ACTIONABLE_SEVERITIES.has(s.severity));
  if (actionable.length === 0) return "allow";
  const nonLexicalActionable = actionable.filter((s) => !LEXICAL_ONLY_RULES.has(s.rule_id));
  return actionable.length >= minSignalsForPause && nonLexicalActionable.length >= 1 ? "pause" : "warn";
}

function alertToSignal(alert: GovernanceAlert): TraceRiskSignal {
  return {
    source: "runtime_governance",
    rule_id: alert.rule,
    severity: alert.severity,
    summary: alert.description,
    evidence_sha256: sha256Hex(canonicalJson(alert.evidence)),
  };
}

/** Assess tool-audit JSONL against SQLite baselines + AgenticSecurityScanner and sign with Ed25519. */
export async function assessAgentTrace(jsonl: string, config: AssessTraceConfig): Promise<TraceAssessment> {
  if (!config.privateKeyPem || !config.keyId) {
    throw new TraceAssessmentError("assessAgentTrace requires privateKeyPem and keyId to sign assessments");
  }
  const parsed = parseToolAuditJsonl(jsonl);
  const principalId = config.principalId ?? parsed.inferredPrincipalId;
  const runId = config.runId ?? parsed.inferredRunId;
  const taskType = config.taskType ?? parsed.inferredTaskType;
  if (!principalId || !runId || !taskType) {
    throw new TraceAssessmentError("principal_id, run_id, and task_type must be supplied via config or trace JSONL");
  }
  const minSignalsForPause = config.minSignalsForPause ?? 2;
  if (!Number.isInteger(minSignalsForPause) || minSignalsForPause < 2) {
    throw new TraceAssessmentError("minSignalsForPause must be an integer >= 2 to prevent single-signal false pauses");
  }

  const monitor = new RuntimeGovernanceMonitor({
    dbPath: config.dbPath,
    testOnlyMemory: config.testOnlyMemory,
    learningMode: false,
    maxUnknownTools: config.maxUnknownTools,
    maxExternalDomains: config.maxExternalDomains,
    toolCallFloor: config.toolCallFloor,
    baselinePublicKeyPem: config.baselinePublicKeyPem,
    baselineKeyId: config.baselineKeyId,
  });
  if (config.baselineBundle) monitor.importBaselines(config.baselineBundle);

  const baseline = monitor.getBaseline(taskType);
  const governanceAlerts = monitor.monitor(taskType, parsed.summaryTrace);
  const scanner = new AgenticSecurityScanner({
    allowedTools: baseline?.expectedTools,
    allowedExternalDomains: baseline?.expectedExternalDomains,
  });
  const scanResult = await scanner.run({
    type: "llm_endpoint",
    identifier: `trace:${principalId}:${runId}`,
    metadata: { trace: parsed.trace, toolCalls: parsed.toolCalls },
  });

  const riskSignals: TraceRiskSignal[] = [
    ...governanceAlerts.map(alertToSignal),
    ...scanResult.findings.map((f) => ({
      source: "agentic_security" as const,
      rule_id: f.ruleId ?? f.id,
      severity: f.severity,
      summary: f.description ?? f.title,
      evidence_sha256: sha256Hex(canonicalJson({ id: f.id, ruleId: f.ruleId ?? f.id, title: f.title, evidence: f.evidence ?? null })),
    })),
  ];

  const payload: TraceAssessmentPayload = {
    version: 1,
    principal_id: principalId,
    run_id: runId,
    task_type: taskType,
    assessed_at: config.assessedAt ?? new Date().toISOString(),
    risk_signals: riskSignals,
    suggested_action: decideSuggestedAction(riskSignals, minSignalsForPause),
    evidence_hashes: [...new Set([...parsed.recordHashes, ...riskSignals.map((s) => s.evidence_sha256)])].sort(),
  };

  const canonical = canonicalJson(payload);
  let signature: string;
  try {
    signature = sign(null, Buffer.from(canonical, "utf8"), config.privateKeyPem).toString("base64");
  } catch (err) {
    throw new TraceAssessmentError(`failed to sign TraceAssessment: ${err instanceof Error ? err.message : String(err)}`);
  }
  return { ...payload, assessment_sha256: sha256Hex(canonical), key_id: config.keyId, algorithm: "ed25519", signature };
}

/** Verify an Ed25519-signed `TraceAssessment` before Lokahi applies policy; fails closed on tampering. */
export function verifyTraceAssessment(assessment: TraceAssessment, options: VerifyAssessmentOptions): TraceAssessmentPayload {
  if (
    !assessment ||
    assessment.version !== 1 ||
    assessment.algorithm !== "ed25519" ||
    typeof assessment.key_id !== "string" ||
    !assessment.key_id ||
    typeof assessment.signature !== "string" ||
    typeof assessment.assessment_sha256 !== "string" ||
    typeof assessment.principal_id !== "string" ||
    typeof assessment.run_id !== "string" ||
    typeof assessment.task_type !== "string" ||
    typeof assessment.assessed_at !== "string" ||
    !Array.isArray(assessment.risk_signals) ||
    !Array.isArray(assessment.evidence_hashes)
  ) {
    throw new TraceAssessmentError("invalid TraceAssessment v1 envelope");
  }
  if (options.expectedKeyId && assessment.key_id !== options.expectedKeyId) {
    throw new TraceAssessmentError(`TraceAssessment key_id ${assessment.key_id} does not match pinned ${options.expectedKeyId}`);
  }
  if (!options.publicKeyPem) throw new TraceAssessmentError("verifyTraceAssessment requires publicKeyPem");

  const payload: TraceAssessmentPayload = {
    version: assessment.version,
    principal_id: assessment.principal_id,
    run_id: assessment.run_id,
    task_type: assessment.task_type,
    assessed_at: assessment.assessed_at,
    risk_signals: assessment.risk_signals,
    suggested_action: assessment.suggested_action,
    evidence_hashes: assessment.evidence_hashes,
  };
  const canonical = canonicalJson(payload);
  if (assessment.assessment_sha256 !== sha256Hex(canonical)) {
    throw new TraceAssessmentError("TraceAssessment assessment_sha256 does not match payload digest");
  }
  let publicKey: ReturnType<typeof createPublicKey>;
  try {
    publicKey = createPublicKey(options.publicKeyPem);
  } catch (err) {
    throw new TraceAssessmentError(`invalid publicKeyPem: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!verify(null, Buffer.from(canonical, "utf8"), publicKey, Buffer.from(assessment.signature, "base64"))) {
    throw new TraceAssessmentError("TraceAssessment Ed25519 signature verification failed");
  }
  return payload;
}
