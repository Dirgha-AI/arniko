import { describe, expect, it } from 'vitest';
import { ADAPTERS, getAdapter, isAgentId } from '../../src/adapters/registry.js';
import { AGENT_IDS } from '../../src/adapters/types.js';

describe('the agent allowlist', () => {
  it('names one reference adapter and the two planned candidates', () => {
    expect(ADAPTERS.map((adapter) => adapter.id)).toEqual([...AGENT_IDS]);
    expect(ADAPTERS.filter((adapter) => adapter.state === 'reference').map((adapter) => adapter.id)).toEqual([
      'codex',
    ]);
    expect(ADAPTERS.filter((adapter) => adapter.state === 'planned').map((adapter) => adapter.id)).toEqual([
      'claude-code',
      'grok-build',
    ]);
  });

  it('gives the reference adapter a binary, a probe, a fixed argv and a reader', () => {
    const codex = getAdapter('codex');
    expect(codex?.binary).toBe('codex');
    expect(codex?.versionArgs).toEqual(['--version']);
    expect(codex?.args?.at(0)).toBe('exec');
    expect(typeof codex?.parse).toBe('function');
  });

  it('gives a planned adapter no binary or argv, so no flag is guessed', () => {
    for (const id of ['claude-code', 'grok-build'] as const) {
      const adapter = getAdapter(id);
      expect(adapter?.binary).toBeNull();
      expect(adapter?.versionArgs).toBeNull();
      expect(adapter?.args).toBeNull();
      expect(adapter?.parse).toBeUndefined();
      expect(adapter?.note.length).toBeGreaterThan(0);
    }
  });

  it('is frozen and answers only for its own ids', () => {
    expect(Object.isFrozen(ADAPTERS)).toBe(true);
    expect(isAgentId('codex')).toBe(true);
    expect(isAgentId('rm')).toBe(false);
    expect(isAgentId(undefined)).toBe(false);
    expect(getAdapter('codex')).toBeDefined();
    expect(getAdapter('codex-extra')).toBeUndefined();
  });
});
