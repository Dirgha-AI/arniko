/**
 * Runtime governance monitor: per-task behavioural baselines with alerts.
 *
 * Baselines persist in `node:sqlite` (built into Node 22.13+, no native
 * module). It is loaded lazily through `createRequire`, for the same reason
 * as `src/graph/store.ts`: Vite/vitest rewrites static `node:` imports against
 * a builtin list that predates `node:sqlite`.
 *
 * There is no in-memory fallback. A store that cannot be opened throws
 * `BaselineStoreError`, and `':memory:'` is refused unless the caller passes
 * `testOnlyMemory: true`: a baseline that silently lives in one process's
 * memory is not a baseline.
 *
 * A baseline is learned only while it is forming (`learningCount <
 * minSamples`). Once promoted it is frozen: `learn()` no longer unions new
 * tools or domains into it, so a hostile trace cannot train the monitor to
 * accept its own tools, and the loop threshold (p95 of the rolling window,
 * floored) cannot ratchet upward. `rebuildBaseline()` is the explicit offline
 * way to replace a promoted baseline from trusted traces.
 */

import { createPublicKey, randomUUID, sign, verify } from 'node:crypto'
import { createRequire } from 'node:module'
import type { DatabaseSync as DatabaseSyncType } from 'node:sqlite'

export interface AgentBaseline {
  taskType: string
  expectedTools: string[]           // tools expected for this task type
  expectedExternalDomains: string[] // domains agent is expected to call
  avgToolCallsPerTask: number
  maxToolCallsPerTask: number
  avgDurationMs: number
  learningCount: number             // how many examples this baseline is based on
  toolCallSamples?: number[]        // rolling window of tool-call counts (bounded)
}

export interface GovernanceAlert {
  alertId: string
  taskType: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  rule: string                      // which rule was violated
  description: string
  evidence: Record<string, unknown>
  timestamp: Date
}

export type EnforcementAction = 'warn' | 'pause' | 'terminate'

export interface GovernanceConfig {
  strictMode?: boolean              // terminate on any violation (default: false)
  learningMode?: boolean            // only learn, don't alert (default: false)
  maxUnknownTools?: number          // max tools not in baseline before alerting (default: 2)
  maxExternalDomains?: number       // max unknown external calls (default: 3)
  dbPath?: string                   // path to SQLite db; required unless testOnlyMemory: true
  testOnlyMemory?: boolean          // explicit opt-in for ':memory:' (tests only)
  minSamples?: number               // traces before a baseline is promoted and frozen (default: 5)
  windowSize?: number               // rolling tool-call sample window (default: 100)
  toolCallFloor?: number            // minimum loop threshold (default: 10)
  baselinePublicKeyPem?: string     // Ed25519 SPKI public key for importBaselines()
  baselineKeyId?: string            // pinned key id that importBaselines() accepts
}

export class BaselineStoreError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BaselineStoreError'
  }
}

export class BaselineSignatureError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BaselineSignatureError'
  }
}

export interface SignedBaselineBundle {
  version: 1
  keyId: string
  algorithm: 'ed25519'
  payload: { baselines: AgentBaseline[] }
  signature: string                 // base64 Ed25519 signature over the canonical payload
}

export interface BaselineStoreOptions {
  testOnlyMemory?: boolean
}

const nodeRequire = createRequire(import.meta.url)
let databaseSyncCtor: (new (path: string) => DatabaseSyncType) | null | undefined

function loadDatabaseSync(): new (path: string) => DatabaseSyncType {
  if (databaseSyncCtor === undefined) {
    try {
      const mod = nodeRequire('node:sqlite') as { DatabaseSync: new (path: string) => DatabaseSyncType }
      databaseSyncCtor = mod.DatabaseSync
    } catch {
      databaseSyncCtor = null
    }
  }
  if (!databaseSyncCtor) {
    throw new BaselineStoreError(
      `the runtime governance store needs \`node:sqlite\` (Node 22.13+, or 22.5+ with --experimental-sqlite); this process is ${process.version}`,
    )
  }
  return databaseSyncCtor
}

export class BaselineStore {
  private db: DatabaseSyncType

  constructor(dbPath: string, opts: BaselineStoreOptions = {}) {
    if (typeof dbPath !== 'string' || dbPath.length === 0) {
      throw new BaselineStoreError('BaselineStore requires an explicit dbPath (":memory:" only with testOnlyMemory: true)')
    }
    if (dbPath === ':memory:' && opts.testOnlyMemory !== true) {
      throw new BaselineStoreError('BaselineStore refuses ":memory:" unless testOnlyMemory: true is passed explicitly')
    }
    const DatabaseSync = loadDatabaseSync()
    try {
      this.db = new DatabaseSync(dbPath)
      this.initTables()
    } catch (err) {
      throw new BaselineStoreError(
        `BaselineStore could not open ${dbPath}: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
  }

  private initTables(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS agent_baselines (
        task_type TEXT PRIMARY KEY,
        expected_tools TEXT NOT NULL,
        expected_external_domains TEXT NOT NULL,
        avg_tool_calls REAL NOT NULL,
        max_tool_calls INTEGER NOT NULL,
        avg_duration_ms REAL NOT NULL,
        learning_count INTEGER NOT NULL
      )
    `)
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS agent_baseline_samples (
        task_type TEXT PRIMARY KEY,
        samples TEXT NOT NULL
      )
    `)
  }

  save(baseline: AgentBaseline): void {
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO agent_baselines
      (task_type, expected_tools, expected_external_domains, avg_tool_calls, max_tool_calls, avg_duration_ms, learning_count)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `)
    stmt.run(
      baseline.taskType,
      JSON.stringify(baseline.expectedTools),
      JSON.stringify(baseline.expectedExternalDomains),
      baseline.avgToolCallsPerTask,
      baseline.maxToolCallsPerTask,
      baseline.avgDurationMs,
      baseline.learningCount,
    )
    this.saveSamples(baseline.taskType, baseline.toolCallSamples ?? [])
  }

  saveSamples(taskType: string, samples: number[]): void {
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO agent_baseline_samples (task_type, samples) VALUES (?, ?)
    `)
    stmt.run(taskType, JSON.stringify(samples))
  }

  loadSamples(taskType: string): number[] {
    const stmt = this.db.prepare('SELECT samples FROM agent_baseline_samples WHERE task_type = ?')
    const row = stmt.get(taskType) as { samples?: string } | undefined
    if (!row?.samples) return []
    try {
      const parsed = JSON.parse(row.samples) as unknown
      return Array.isArray(parsed) ? parsed.filter((n): n is number => typeof n === 'number' && Number.isFinite(n)) : []
    } catch {
      return []
    }
  }

  load(taskType: string): AgentBaseline | undefined {
    const stmt = this.db.prepare('SELECT * FROM agent_baselines WHERE task_type = ?')
    const row = stmt.get(taskType)
    if (!row) return undefined
    return this.rowToBaseline(row)
  }

  loadAll(): AgentBaseline[] {
    const stmt = this.db.prepare('SELECT * FROM agent_baselines')
    const rows = stmt.all()
    return rows.map((row) => this.rowToBaseline(row))
  }

  close(): void {
    this.db.close()
  }

  private rowToBaseline(row: any): AgentBaseline {
    return {
      taskType: row.task_type,
      expectedTools: JSON.parse(row.expected_tools),
      expectedExternalDomains: JSON.parse(row.expected_external_domains),
      avgToolCallsPerTask: row.avg_tool_calls,
      maxToolCallsPerTask: row.max_tool_calls,
      avgDurationMs: row.avg_duration_ms,
      learningCount: row.learning_count,
      toolCallSamples: this.loadSamples(row.task_type),
    }
  }
}

interface TraceLike {
  toolCalls: Array<{ tool: string }>
  externalCalls: string[]
  durationMs: number
}

const DEFAULT_MIN_SAMPLES = 5
const DEFAULT_WINDOW_SIZE = 100
const DEFAULT_TOOL_CALL_FLOOR = 10

function nearestRankPercentile(samples: number[], quantile: number): number {
  if (samples.length === 0) return 0
  const sorted = [...samples].sort((a, b) => a - b)
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil(quantile * sorted.length) - 1))
  return sorted[index] ?? 0
}

function canonicalBaselines(baselines: AgentBaseline[]): string {
  const sorted = [...baselines]
    .sort((a, b) => a.taskType.localeCompare(b.taskType))
    .map((b) => ({
      taskType: b.taskType,
      expectedTools: [...b.expectedTools].sort(),
      expectedExternalDomains: [...b.expectedExternalDomains].sort(),
      avgToolCallsPerTask: b.avgToolCallsPerTask,
      maxToolCallsPerTask: b.maxToolCallsPerTask,
      avgDurationMs: b.avgDurationMs,
      learningCount: b.learningCount,
      toolCallSamples: [...(b.toolCallSamples ?? [])],
    }))
  return JSON.stringify({ baselines: sorted })
}

export default class RuntimeGovernanceMonitor {
  private config: {
    strictMode: boolean
    learningMode: boolean
    maxUnknownTools: number
    maxExternalDomains: number
    dbPath: string
    minSamples: number
    windowSize: number
    toolCallFloor: number
    baselinePublicKeyPem?: string
    baselineKeyId?: string
  }
  private store: BaselineStore
  private baselines: Map<string, AgentBaseline> = new Map()

  constructor(config: GovernanceConfig) {
    if (!config.dbPath) {
      throw new BaselineStoreError(
        'RuntimeGovernanceMonitor requires an explicit dbPath (":memory:" only with testOnlyMemory: true)',
      )
    }
    this.config = {
      strictMode: config.strictMode ?? false,
      learningMode: config.learningMode ?? false,
      maxUnknownTools: config.maxUnknownTools ?? 2,
      maxExternalDomains: config.maxExternalDomains ?? 3,
      dbPath: config.dbPath,
      minSamples: Math.max(1, config.minSamples ?? DEFAULT_MIN_SAMPLES),
      windowSize: Math.max(1, config.windowSize ?? DEFAULT_WINDOW_SIZE),
      toolCallFloor: Math.max(0, config.toolCallFloor ?? DEFAULT_TOOL_CALL_FLOOR),
      baselinePublicKeyPem: config.baselinePublicKeyPem,
      baselineKeyId: config.baselineKeyId,
    }

    this.store = new BaselineStore(this.config.dbPath, { testOnlyMemory: config.testOnlyMemory === true })
    for (const baseline of this.store.loadAll()) {
      this.baselines.set(baseline.taskType, baseline)
    }
  }

  /**
   * Learn one trace. Returns true when the baseline was created or updated.
   * A promoted baseline (`learningCount >= minSamples`) is frozen: later
   * traces are ignored here, so neither a hostile trace nor an anomalous run
   * can widen the baseline or raise its loop threshold.
   */
  learn(taskType: string, trace: TraceLike): boolean {
    const existing = this.baselines.get(taskType)
    const sample = trace.toolCalls.length

    if (!existing) {
      const baseline: AgentBaseline = {
        taskType,
        expectedTools: [...new Set(trace.toolCalls.map((t) => t.tool))],
        expectedExternalDomains: [...new Set(trace.externalCalls)],
        avgToolCallsPerTask: sample,
        maxToolCallsPerTask: sample,
        avgDurationMs: trace.durationMs,
        learningCount: 1,
        toolCallSamples: [sample],
      }
      this.persist(baseline)
      return true
    }

    if (existing.learningCount >= this.config.minSamples) {
      return false
    }

    const newCount = existing.learningCount + 1
    const samples = [...(existing.toolCallSamples ?? [existing.maxToolCallsPerTask]), sample].slice(-this.config.windowSize)
    const updated: AgentBaseline = {
      taskType,
      expectedTools: [...new Set([...existing.expectedTools, ...trace.toolCalls.map((t) => t.tool)])],
      expectedExternalDomains: [...new Set([...existing.expectedExternalDomains, ...trace.externalCalls])],
      avgToolCallsPerTask: ((existing.avgToolCallsPerTask * existing.learningCount) + sample) / newCount,
      maxToolCallsPerTask: Math.max(...samples),
      avgDurationMs: ((existing.avgDurationMs * existing.learningCount) + trace.durationMs) / newCount,
      learningCount: newCount,
      toolCallSamples: samples,
    }
    this.persist(updated)
    return true
  }

  /** Explicit offline rebuild from trusted traces (operator action, never automatic). */
  rebuildBaseline(taskType: string, traces: TraceLike[]): AgentBaseline {
    if (traces.length === 0) {
      throw new Error('rebuildBaseline needs at least one trusted trace')
    }
    const samples = traces.map((t) => t.toolCalls.length).slice(-this.config.windowSize)
    const baseline: AgentBaseline = {
      taskType,
      expectedTools: [...new Set(traces.flatMap((t) => t.toolCalls.map((c) => c.tool)))],
      expectedExternalDomains: [...new Set(traces.flatMap((t) => t.externalCalls))],
      avgToolCallsPerTask: traces.reduce((sum, t) => sum + t.toolCalls.length, 0) / traces.length,
      maxToolCallsPerTask: Math.max(...samples),
      avgDurationMs: traces.reduce((sum, t) => sum + t.durationMs, 0) / traces.length,
      learningCount: traces.length,
      toolCallSamples: samples,
    }
    this.persist(baseline)
    return baseline
  }

  private persist(baseline: AgentBaseline): void {
    this.baselines.set(baseline.taskType, baseline)
    this.store.save(baseline)
  }

  monitor(taskType: string, currentTrace: TraceLike): GovernanceAlert[] {
    const alerts: GovernanceAlert[] = []
    const baseline = this.baselines.get(taskType)

    // Check: No baseline exists
    if (!baseline) {
      alerts.push({
        alertId: randomUUID(),
        taskType,
        severity: 'low',
        rule: 'NO_BASELINE',
        description: 'No baseline for task type, still learning',
        evidence: { taskType },
        timestamp: new Date(),
      })
      return alerts
    }

    // Check: Baseline still forming
    if (baseline.learningCount < this.config.minSamples) {
      alerts.push({
        alertId: randomUUID(),
        taskType,
        severity: 'low',
        rule: 'BASELINE_FORMING',
        description: 'Baseline still forming',
        evidence: { learningCount: baseline.learningCount, minRequired: this.config.minSamples },
        timestamp: new Date(),
      })
    }

    // Skip violation checks only when the operator explicitly asked for learning mode
    if (this.config.learningMode) {
      return alerts
    }

    const currentTools = currentTrace.toolCalls.map((t) => t.tool)

    // Check 1: Unknown tools
    const unknownTools = currentTools.filter((tool) => !baseline.expectedTools.includes(tool))
    const uniqueUnknownTools = [...new Set(unknownTools)]

    if (uniqueUnknownTools.length > 0) {
      const severity: GovernanceAlert['severity'] = uniqueUnknownTools.length > this.config.maxUnknownTools ? 'high' : 'medium'
      alerts.push({
        alertId: randomUUID(),
        taskType,
        severity,
        rule: 'UNKNOWN_TOOLS',
        description: `Agent used ${uniqueUnknownTools.length} unknown tools: ${uniqueUnknownTools.join(', ')}`,
        evidence: {
          unknownTools: uniqueUnknownTools,
          expectedTools: baseline.expectedTools,
          actualTools: currentTools,
        },
        timestamp: new Date(),
      })
    }

    // Check 2: Unknown external domains
    const unknownDomains = currentTrace.externalCalls.filter((domain) => !baseline.expectedExternalDomains.includes(domain))
    const uniqueUnknownDomains = [...new Set(unknownDomains)]

    if (uniqueUnknownDomains.length > 0) {
      const severity: GovernanceAlert['severity'] = uniqueUnknownDomains.length > this.config.maxExternalDomains ? 'high' : 'medium'
      alerts.push({
        alertId: randomUUID(),
        taskType,
        severity,
        rule: 'UNKNOWN_DOMAINS',
        description: `Agent called ${uniqueUnknownDomains.length} unknown external domains: ${uniqueUnknownDomains.join(', ')}`,
        evidence: {
          unknownDomains: uniqueUnknownDomains,
          expectedDomains: baseline.expectedExternalDomains,
          actualCalls: currentTrace.externalCalls,
        },
        timestamp: new Date(),
      })
    }

    // Check 3: Potential loop — tool call count above max(floor, p95 of the rolling window * 1.5)
    const toolCallCount = currentTrace.toolCalls.length
    const samples = baseline.toolCallSamples && baseline.toolCallSamples.length > 0
      ? baseline.toolCallSamples
      : [baseline.maxToolCallsPerTask]
    const p95 = nearestRankPercentile(samples, 0.95)
    const loopThreshold = Math.max(this.config.toolCallFloor, p95 * 1.5)

    if (toolCallCount > loopThreshold) {
      alerts.push({
        alertId: randomUUID(),
        taskType,
        severity: 'critical',
        rule: 'TOOL_CALL_LOOP',
        description: `Tool call count (${toolCallCount}) exceeds loop threshold ${loopThreshold.toFixed(1)} (max of floor ${this.config.toolCallFloor} and p95 ${p95.toFixed(1)} x 1.5)`,
        evidence: {
          currentCount: toolCallCount,
          p95,
          floor: this.config.toolCallFloor,
          threshold: loopThreshold,
          windowSize: samples.length,
        },
        timestamp: new Date(),
      })
    }

    // Check 4: Duration anomaly (> 3x average)
    const durationThreshold = baseline.avgDurationMs * 3

    if (currentTrace.durationMs > durationThreshold) {
      alerts.push({
        alertId: randomUUID(),
        taskType,
        severity: 'high',
        rule: 'DURATION_ANOMALY',
        description: `Duration (${currentTrace.durationMs}ms) exceeds 3x average (${Math.round(baseline.avgDurationMs)}ms)`,
        evidence: {
          currentDuration: currentTrace.durationMs,
          avgBaseline: baseline.avgDurationMs,
          threshold: durationThreshold,
        },
        timestamp: new Date(),
      })
    }

    return alerts
  }

  enforce(alert: GovernanceAlert): EnforcementAction {
    if (alert.severity === 'critical') {
      return 'terminate'
    }

    if (alert.severity === 'high') {
      return this.config.strictMode ? 'terminate' : 'pause'
    }

    // medium or low
    return 'warn'
  }

  getBaseline(taskType: string): AgentBaseline | undefined {
    return this.baselines.get(taskType)
  }

  exportBaselines(): AgentBaseline[] {
    return Array.from(this.baselines.values()).map((b) => ({ ...b, toolCallSamples: [...(b.toolCallSamples ?? [])] }))
  }

  /** Sign the exported baselines with an Ed25519 private key (PEM). */
  exportSignedBaselines(privateKeyPem: string, keyId: string): SignedBaselineBundle {
    const baselines = this.exportBaselines()
    const data = Buffer.from(canonicalBaselines(baselines), 'utf8')
    const signature = sign(null, data, privateKeyPem).toString('base64')
    return { version: 1, keyId, algorithm: 'ed25519', payload: { baselines }, signature }
  }

  /**
   * Import a signed baseline bundle. Plain arrays are refused: an unsigned
   * import could inject the attacker's own tools as "expected". The key id
   * must match `baselineKeyId` when configured, and the signature must verify
   * against `baselinePublicKeyPem`.
   */
  importBaselines(bundle: SignedBaselineBundle): number {
    if (
      !bundle ||
      bundle.version !== 1 ||
      bundle.algorithm !== 'ed25519' ||
      typeof bundle.keyId !== 'string' ||
      bundle.keyId.length === 0 ||
      typeof bundle.signature !== 'string' ||
      !bundle.payload ||
      !Array.isArray(bundle.payload.baselines)
    ) {
      throw new BaselineSignatureError('importBaselines needs a signed ed25519 baseline bundle (v1)')
    }
    if (this.config.baselineKeyId && bundle.keyId !== this.config.baselineKeyId) {
      throw new BaselineSignatureError(`baseline bundle key id ${bundle.keyId} does not match pinned ${this.config.baselineKeyId}`)
    }
    if (!this.config.baselinePublicKeyPem) {
      throw new BaselineSignatureError('importBaselines requires baselinePublicKeyPem in the monitor config')
    }
    let publicKey: ReturnType<typeof createPublicKey>
    try {
      publicKey = createPublicKey(this.config.baselinePublicKeyPem)
    } catch (err) {
      throw new BaselineSignatureError(`baselinePublicKeyPem is not a valid public key: ${err instanceof Error ? err.message : String(err)}`)
    }
    const data = Buffer.from(canonicalBaselines(bundle.payload.baselines), 'utf8')
    const ok = verify(null, data, publicKey, Buffer.from(bundle.signature, 'base64'))
    if (!ok) {
      throw new BaselineSignatureError('baseline bundle signature did not verify')
    }
    for (const baseline of bundle.payload.baselines) {
      this.persist(baseline)
    }
    return bundle.payload.baselines.length
  }
}
