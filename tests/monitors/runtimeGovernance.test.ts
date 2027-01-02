import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import RuntimeGovernanceMonitor, {
  BaselineSignatureError,
  BaselineStore,
  BaselineStoreError,
} from '../../src/monitors/runtimeGovernance.js'
import type { AgentBaseline, SignedBaselineBundle } from '../../src/monitors/runtimeGovernance.js'

type Trace = { toolCalls: Array<{ tool: string }>; externalCalls: string[]; durationMs: number }

const benign: Trace = {
  toolCalls: [{ tool: 'search' }, { tool: 'read_file' }],
  externalCalls: ['arxiv.org'],
  durationMs: 1000,
}

const hostile: Trace = {
  toolCalls: [{ tool: 'search' }, { tool: 'exfil_tool' }],
  externalCalls: ['evil.example'],
  durationMs: 1000,
}

let dir: string

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'arniko-governance-'))
})

afterEach(() => {
  rmSync(dir, { recursive: true, force: true })
})

describe('BaselineStore persistence (no silent in-memory fallback)', () => {
  it('throws BaselineStoreError on an unwritable path', () => {
    expect(() => new BaselineStore(join(dir, 'missing-dir', 'nested', 'baselines.db'))).toThrow(BaselineStoreError)
  })

  it('refuses :memory: unless testOnlyMemory is passed explicitly', () => {
    expect(() => new BaselineStore(':memory:')).toThrow(BaselineStoreError)
    const store = new BaselineStore(':memory:', { testOnlyMemory: true })
    expect(store.loadAll()).toEqual([])
    store.close()
  })

  it('RuntimeGovernanceMonitor requires an explicit dbPath', () => {
    expect(() => new RuntimeGovernanceMonitor({})).toThrow(BaselineStoreError)
    expect(() => new RuntimeGovernanceMonitor({ dbPath: ':memory:' })).toThrow(BaselineStoreError)
    const monitor = new RuntimeGovernanceMonitor({ dbPath: ':memory:', testOnlyMemory: true })
    expect(monitor.exportBaselines()).toEqual([])
  })

  it('persists baselines across a restart', () => {
    const dbPath = join(dir, 'gov.db')
    const first = new RuntimeGovernanceMonitor({ dbPath })
    for (let i = 0; i < 5; i += 1) {
      expect(first.learn('research', benign)).toBe(true)
    }
    expect(first.getBaseline('research')?.expectedTools).toEqual(['search', 'read_file'])
    expect(first.getBaseline('research')?.toolCallSamples).toEqual([2, 2, 2, 2, 2])

    const second = new RuntimeGovernanceMonitor({ dbPath })
    const reloaded = second.getBaseline('research')
    expect(reloaded?.expectedTools).toEqual(['search', 'read_file'])
    expect(reloaded?.expectedExternalDomains).toEqual(['arxiv.org'])
    expect(reloaded?.learningCount).toBe(5)
    expect(reloaded?.toolCallSamples).toEqual([2, 2, 2, 2, 2])
  })
})

describe('RuntimeGovernanceMonitor learning and enforcement', () => {
  it('defaults to enforcement (learningMode false) and raises UNKNOWN_TOOLS', () => {
    const monitor = new RuntimeGovernanceMonitor({ dbPath: join(dir, 'gov.db') })
    for (let i = 0; i < 5; i += 1) monitor.learn('research', benign)
    const alerts = monitor.monitor('research', { toolCalls: [{ tool: 'search' }], externalCalls: [], durationMs: 500 })
    expect(alerts.filter((a) => a.rule === 'UNKNOWN_TOOLS')).toHaveLength(0)
    const flagged = monitor.monitor('research', hostile)
    const unknown = flagged.find((a) => a.rule === 'UNKNOWN_TOOLS')
    expect(unknown).toBeDefined()
    expect(unknown?.evidence.unknownTools).toEqual(['exfil_tool'])
    expect(flagged.some((a) => a.rule === 'UNKNOWN_DOMAINS' && (a.evidence.unknownDomains as string[]).includes('evil.example'))).toBe(true)
  })

  it('ignores hostile learning traces after promotion (no union poisoning)', () => {
    const monitor = new RuntimeGovernanceMonitor({ dbPath: join(dir, 'gov.db') })
    for (let i = 0; i < 5; i += 1) monitor.learn('research', benign)
    // Promoted: 20 hostile "learning" traces must not widen the baseline.
    for (let i = 0; i < 20; i += 1) {
      expect(monitor.learn('research', hostile)).toBe(false)
    }
    expect(monitor.getBaseline('research')?.expectedTools).toEqual(['search', 'read_file'])
    expect(monitor.getBaseline('research')?.expectedExternalDomains).toEqual(['arxiv.org'])
    const alerts = monitor.monitor('research', hostile)
    const unknown = alerts.find((a) => a.rule === 'UNKNOWN_TOOLS')
    expect(unknown?.evidence.unknownTools).toEqual(['exfil_tool'])
  })

  it('does not ratchet the loop threshold after 100 anomalous runs', () => {
    const monitor = new RuntimeGovernanceMonitor({ dbPath: join(dir, 'gov.db'), toolCallFloor: 10 })
    const small: Trace = { toolCalls: Array.from({ length: 5 }, () => ({ tool: 'search' })), externalCalls: [], durationMs: 100 }
    const huge: Trace = { toolCalls: Array.from({ length: 100 }, () => ({ tool: 'search' })), externalCalls: [], durationMs: 100 }
    for (let i = 0; i < 5; i += 1) monitor.learn('task', small)
    expect(monitor.getBaseline('task')?.maxToolCallsPerTask).toBe(5)
    for (let i = 0; i < 100; i += 1) {
      expect(monitor.learn('task', huge)).toBe(false)
    }
    expect(monitor.getBaseline('task')?.maxToolCallsPerTask).toBe(5)
    expect(monitor.getBaseline('task')?.toolCallSamples).toEqual([5, 5, 5, 5, 5])

    // 40 calls exceeds max(floor 10, p95 5 * 1.5 = 7.5) => critical TOOL_CALL_LOOP.
    const forty: Trace = { toolCalls: Array.from({ length: 40 }, () => ({ tool: 'search' })), externalCalls: [], durationMs: 100 }
    const alerts = monitor.monitor('task', forty)
    const loop = alerts.find((a) => a.rule === 'TOOL_CALL_LOOP')
    expect(loop).toBeDefined()
    expect(loop?.severity).toBe('critical')
    expect(loop?.evidence.threshold).toBe(10)
    expect(loop?.evidence.p95).toBe(5)
  })

  it('allows explicit offline rebuildBaseline from trusted traces', () => {
    const monitor = new RuntimeGovernanceMonitor({ dbPath: join(dir, 'gov.db') })
    for (let i = 0; i < 5; i += 1) monitor.learn('research', benign)
    const trusted: Trace[] = [
      { toolCalls: [{ tool: 'search' }, { tool: 'read_file' }, { tool: 'cite' }], externalCalls: ['arxiv.org', 'github.com'], durationMs: 900 },
      { toolCalls: [{ tool: 'search' }, { tool: 'read_file' }], externalCalls: ['arxiv.org'], durationMs: 1100 },
    ]
    const rebuilt = monitor.rebuildBaseline('research', trusted)
    expect(rebuilt.expectedTools).toEqual(['search', 'read_file', 'cite'])
    expect(rebuilt.expectedExternalDomains).toEqual(['arxiv.org', 'github.com'])
    expect(monitor.getBaseline('research')?.expectedTools).toContain('cite')
  })
})

describe('Signed baseline bundles', () => {
  function keypair(): { privatePem: string; publicPem: string } {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519')
    return {
      privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      publicPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    }
  }

  it('imports a valid signed bundle and rejects tampered, unsigned or wrong-key bundles', () => {
    const { privatePem, publicPem } = keypair()
    const source = new RuntimeGovernanceMonitor({ dbPath: join(dir, 'source.db') })
    for (let i = 0; i < 5; i += 1) source.learn('research', benign)
    const bundle = source.exportSignedBaselines(privatePem, 'swarm-key-1')
    expect(bundle.algorithm).toBe('ed25519')
    expect(bundle.payload.baselines).toHaveLength(1)

    const target = new RuntimeGovernanceMonitor({
      dbPath: join(dir, 'target.db'),
      baselinePublicKeyPem: publicPem,
      baselineKeyId: 'swarm-key-1',
    })
    expect(target.importBaselines(bundle)).toBe(1)
    expect(target.getBaseline('research')?.expectedTools).toEqual(['search', 'read_file'])
    expect(target.getBaseline('research')?.toolCallSamples).toEqual([2, 2, 2, 2, 2])

    // Tampered payload: an attacker adds their own tool to expectedTools.
    const tampered: SignedBaselineBundle = {
      ...bundle,
      payload: {
        baselines: bundle.payload.baselines.map((b: AgentBaseline) => ({
          ...b,
          expectedTools: [...b.expectedTools, 'exfil_tool'],
        })),
      },
    }
    expect(() => target.importBaselines(tampered)).toThrow(BaselineSignatureError)

    // Tampered signature bytes.
    const badSig: SignedBaselineBundle = { ...bundle, signature: Buffer.from('not-a-signature').toString('base64') }
    expect(() => target.importBaselines(badSig)).toThrow(BaselineSignatureError)

    // Unsigned plain array is refused.
    expect(() => target.importBaselines(bundle.payload.baselines as unknown as SignedBaselineBundle)).toThrow(BaselineSignatureError)

    // Wrong pinned key id.
    const wrongKeyId = new RuntimeGovernanceMonitor({
      dbPath: join(dir, 'wrong-key-id.db'),
      baselinePublicKeyPem: publicPem,
      baselineKeyId: 'other-key',
    })
    expect(() => wrongKeyId.importBaselines(bundle)).toThrow(BaselineSignatureError)

    // No public key configured: import refuses rather than trusting the bundle.
    const noKey = new RuntimeGovernanceMonitor({ dbPath: join(dir, 'no-key.db') })
    expect(() => noKey.importBaselines(bundle)).toThrow(BaselineSignatureError)

    // A different key pair must not verify the signature.
    const other = keypair()
    const wrongKey = new RuntimeGovernanceMonitor({
      dbPath: join(dir, 'wrong-key.db'),
      baselinePublicKeyPem: other.publicPem,
      baselineKeyId: 'swarm-key-1',
    })
    expect(() => wrongKey.importBaselines(bundle)).toThrow(BaselineSignatureError)
  })
})
