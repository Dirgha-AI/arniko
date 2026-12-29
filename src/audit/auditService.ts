import { desc, sql } from 'drizzle-orm';
import * as schema from '../db/schema.js';
import { AuditLogger } from '../integrations/siem.js';
import type { Principal } from '../auth/types.js';
import type { TenancyDb } from '../auth/store.js';
import { logger } from '../observability/logger.js';
import type { DeliberationRecord } from '../triage/types.js';

export type AuditOutcome = 'success' | 'denied' | 'error';
export type AuditSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface AuditRecordInput {
  principal: Principal;
  /** Dotted verb, e.g. `scan.create`, `findings.read`, `project.list`. */
  action: string;
  resourceType: string;
  resourceId?: string | null;
  outcome: AuditOutcome;
  severity?: AuditSeverity;
  projectId?: string | null;
  details?: Record<string, unknown>;
  sourceIp?: string | null;
  userAgent?: string | null;
}

export interface DeliberationAuditOptions {
  sourceIp?: string | null;
  userAgent?: string | null;
}

/** The audit row for one local deliberation: who decided, when, why, role and trust; never a state or raw source. */
export function deliberationAuditInput(
  record: DeliberationRecord,
  principal: Principal,
  options: DeliberationAuditOptions = {},
): AuditRecordInput {
  const outcome: AuditOutcome =
    record.status === 'recorded' || record.status === 'partial' ? 'success'
      : record.status === 'rejected' || record.status === 'conflict' ? 'denied' : 'error';
  return {
    principal, action: 'finding.deliberate', resourceType: 'finding',
    resourceId: record.target.nativeFindingId ?? record.external.externalId,
    outcome, severity: outcome === 'success' ? 'info' : 'medium',
    details: {
      deliberationId: record.id, action: record.action, status: record.status, failureCode: record.failureCode,
      purpose: record.purpose, rationale: record.rationale, role: record.actor.role, trust: record.actor.trust,
      actorId: record.actor.id, decidedAt: record.decidedAt, nativeFindingId: record.target.nativeFindingId,
      nativeStateBefore: record.target.nativeState, nativeStateAfter: record.nativeStateAfter,
      externalSource: record.external.source, externalModel: record.external.model,
      externalVerdict: record.external.verdict, externalId: record.external.externalId,
      sourceSnapshotHash: record.sourceSnapshotHash, redactions: record.redactions,
    },
    sourceIp: options.sourceIp ?? null, userAgent: options.userAgent ?? null,
  };
}

/** The hash an empty chain starts from; `AuditLogger` seeds itself with this. */
const GENESIS_HASH = '0'.repeat(64);

/** Advisory lock key: `hashtext` of a constant, so every instance agrees on it. */
const CHAIN_LOCK = sql`select pg_advisory_xact_lock(hashtext('arniko_audit_log'))`;

/**
 * The audit trail: one append-only row per authenticated action, chained by
 * the SHA-256 hash `AuditLogger` computes.
 *
 * `AuditLogger` owns the chain; this class owns persistence, ordering and the
 * lock that keeps the chain contiguous.
 *
 * Each append runs in a transaction that first takes an advisory lock and then
 * reads the hash of the newest committed row. That does three things the
 * promise queue alone cannot: two server instances sharing a database cannot
 * fork the chain, a failed insert cannot leave the in-memory head ahead of the
 * committed one, and a restarted process continues rather than starting over.
 * An append failure is logged rather than thrown: a scan that succeeded should
 * not report failure because its audit row did not.
 */
export class AuditService {
  private readonly logger = new AuditLogger({
    storage: 'postgres',
    retentionDays: 365,
    exportFormat: 'json',
    // The database is the record; keeping a second copy in the heap would grow
    // with the request count of a process that never exits.
    retainEvents: 0,
  });
  private tail: Promise<void> = Promise.resolve();
  private warnedNoStore = false;

  constructor(private readonly db: TenancyDb | null) {}

  /** Continue the existing chain from the newest persisted row. */
  async start(): Promise<void> {
    if (this.db) {
      try {
        const rows = await this.db
          .select({ currentHash: schema.auditLog.currentHash })
          .from(schema.auditLog)
          .orderBy(desc(schema.auditLog.sequence))
          .limit(1);
        const last = rows[0];
        if (last) this.logger.resumeFrom(last.currentHash);
      } catch (error) {
        logger.error('audit.chain_resume_failed', { err: error });
      }
    }
  }

  /**
   * Append one event. Resolves when the row is written (or dropped because no
   * database is configured); it never rejects.
   */
  record(input: AuditRecordInput): Promise<void> {
    const run = this.tail.then(() => this.append(input));
    this.tail = run.catch(() => undefined);
    return run;
  }

  /** Append one local deliberation action; the row never changes a finding state. */
  recordDeliberation(record: DeliberationRecord, principal: Principal, options: DeliberationAuditOptions = {}): Promise<void> {
    return this.record(deliberationAuditInput(record, principal, options));
  }

  /** Wait for every append scheduled so far. */
  async flush(): Promise<void> {
    await this.tail;
  }

  private async append(input: AuditRecordInput): Promise<void> {
    try {
      if (!this.db) {
        if (!this.warnedNoStore) {
          logger.warn('audit.no_database', {
            message: 'audit events are chained in memory and not persisted',
          });
          this.warnedNoStore = true;
        }
        await this.logger.logEvent(this.eventFor(input));
        return;
      }

      await this.db.transaction(async (tx) => {
        await tx.execute(CHAIN_LOCK);
        const head = await tx
          .select({ currentHash: schema.auditLog.currentHash })
          .from(schema.auditLog)
          .orderBy(desc(schema.auditLog.sequence))
          .limit(1);
        // An empty table is not "no opinion": an earlier insert may have
        // advanced the in-memory head and then rolled back, so the genesis
        // hash is re-seeded rather than assumed.
        this.logger.resumeFrom(head[0]?.currentHash ?? GENESIS_HASH);

        const entry = await this.logger.logEvent(this.eventFor(input));

        await tx.insert(schema.auditLog).values({
          id: entry.id,
          occurredAt: new Date(entry.timestamp),
          actorUserId: entry.userId,
          actorApiKeyId: input.principal.apiKeyId,
          organisationId: input.principal.organisationId,
          projectId: input.projectId ?? null,
          action: entry.action,
          resourceType: input.resourceType,
          resourceId: input.resourceId ?? null,
          outcome: input.outcome,
          severity: entry.severity,
          sourceIp: entry.sourceIp ?? null,
          userAgent: entry.userAgent ?? null,
          details: entry.details,
          previousHash: entry.previousHash,
          currentHash: entry.currentHash,
        });
      });
    } catch (error) {
      logger.error('audit.record_failed', { action: input.action, err: error });
    }
  }

  private eventFor(input: AuditRecordInput) {
    return {
      eventType: 'arniko.api',
      severity: input.severity ?? 'info',
      userId: input.principal.userId,
      action: input.action,
      resource: `${input.resourceType}:${input.resourceId ?? '*'}`,
      outcome: (input.outcome === 'denied' ? 'blocked' : input.outcome) as 'success' | 'blocked' | 'error',
      details: {
        credential: input.principal.credential,
        organisationId: input.principal.organisationId,
        projectId: input.projectId ?? null,
        ...input.details,
      },
      sourceIp: input.sourceIp ?? undefined,
      userAgent: input.userAgent ?? undefined,
    };
  }
}
