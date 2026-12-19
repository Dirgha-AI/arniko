/**
 * The suite registry, the doctor and the fail-closed runner.
 *
 * These tests pin the three claims decision 0038 makes: one name per thing, a
 * missing module is a row with a reason (never a silent skip), and a command
 * that needs a module refuses rather than running without it.
 */
import { describe, expect, it } from 'vitest';
import { binaryProbe, pythonPackageProbe, SUITE_MODULES, versionFrom, type ProbeEnvironment } from '../../src/suite/registry.js';
import { doctorJson, formatDoctor, runDoctor } from '../../src/suite/doctor.js';
import { runDecide, runGate, execNoShell } from '../../src/suite/exec.js';

function env(answers: Record<string, { code: number; stdout?: string; stderr?: string } | 'ENOENT'>): ProbeEnvironment {
  return {
    platform: 'linux',
    exec: async (file, args) => {
      const command = args.join(' ');
      for (const [pattern, answer] of Object.entries(answers)) {
        // Exact command or exact program name: a substring match would let
        // `pip show arniko` answer for `pip show arniko-ddm`.
        if (command === pattern || command.endsWith(` ${pattern}`) || file === pattern) {
          if (answer === 'ENOENT') throw Object.assign(new Error(`spawn ${file} ENOENT`), { code: 'ENOENT' });
          return { code: answer.code, stdout: answer.stdout ?? '', stderr: answer.stderr ?? '' };
        }
      }
      throw Object.assign(new Error(`spawn ${file} ENOENT`), { code: 'ENOENT' });
    },
  };
}

describe('the module map', () => {
  it('has one row per id and one owner per command', () => {
    const ids = SUITE_MODULES.map((m) => m.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const m of SUITE_MODULES) expect(m.command.startsWith('arniko ')).toBe(true);
  });

  it('gives every module an install line and says what its absence changes', () => {
    for (const m of SUITE_MODULES) {
      expect(m.install.length, `${m.id} has no install line`).toBeGreaterThan(0);
      expect(m.ifMissing.length, `${m.id} does not say what is lost`).toBeGreaterThan(0);
    }
  });

  it('never lets a module claim the umbrella name: the decision model is arniko-ddm', () => {
    expect(SUITE_MODULES.filter((m) => m.packageName === 'arniko')).toEqual([]);
    expect(SUITE_MODULES.find((m) => m.id === 'decide')?.packageName).toBe('arniko-ddm');
  });

  it('marks the in-process product commands required and the external ones optional', () => {
    expect(SUITE_MODULES.filter((m) => m.required).map((m) => m.id).sort()).toEqual(['engage', 'scan']);
  });
});

describe('probes', () => {
  it('reads a version from the first dotted number', () => {
    expect(versionFrom('lokahi 1.3.3')).toBe('1.3.3');
    expect(versionFrom('go version go1.22.1 linux/amd64')).toBe('1.22.1');
    expect(versionFrom('no numbers here')).toBeUndefined();
  });

  it('reports a binary absent when it is not on PATH', async () => {
    const r = await binaryProbe('lokahi')(env({}));
    expect(r.available).toBe(false);
    expect(r.reason).toContain('not on PATH');
  });

  it('reports a binary that answers with its version', async () => {
    const r = await binaryProbe('lokahi')(env({ lokahi: { code: 0, stdout: 'lokahi 1.3.3' } }));
    expect(r).toEqual({ available: true, version: '1.3.3' });
  });

  it('reports a binary that exits non-zero as unavailable with its output', async () => {
    const r = await binaryProbe('lokahi')(env({ lokahi: { code: 3, stderr: 'no policy' } }));
    expect(r.available).toBe(false);
    expect(r.reason).toContain('exited 3');
    expect(r.reason).toContain('no policy');
  });

  it('prefers the current python name and warns when only the legacy one is installed', async () => {
    const current = await pythonPackageProbe('arniko-ddm', 'arniko')(env({ 'pip show arniko-ddm': { code: 0, stdout: 'Name: arniko-ddm\nVersion: 0.2.0\n' } }));
    expect(current).toEqual({ available: true, version: '0.2.0' });
    const legacy = await pythonPackageProbe('arniko-ddm', 'arniko')(env({ 'pip show arniko': { code: 0, stdout: 'Version: 0.1.0\n' } }));
    expect(legacy.available).toBe(true);
    expect(legacy.reason).toContain('legacy name');
  });
});

describe('the doctor', () => {
  it('passes when the required modules answer, and reports the optional ones missing', async () => {
    const report = await runDoctor(env({}));
    expect(report.ok).toBe(true);
    const gate = report.statuses.find((s) => s.module.id === 'gate');
    expect(gate?.result.available).toBe(false);
    expect(gate?.result.reason).toBeTruthy();
  });

  it('fails and names the required module that is missing', async () => {
    const broken = [{ ...SUITE_MODULES[0]!, probe: async () => ({ available: false, reason: 'gone' }) }];
    const report = await runDoctor(env({}), broken);
    expect(report.ok).toBe(false);
    expect(report.missingRequired).toEqual(['scan']);
  });

  it('turns a probe that throws into a failure row, not an exception', async () => {
    const throwing = [{ ...SUITE_MODULES[0]!, probe: async () => { throw new Error('boom'); } }];
    const report = await runDoctor(env({}), throwing);
    expect(report.statuses[0]?.result.available).toBe(false);
    expect(report.statuses[0]?.result.reason).toContain('boom');
  });

  it('prints the reason and the install line for a missing module', async () => {
    const report = await runDoctor(env({}));
    const text = formatDoctor(report).join('\n');
    expect(text).toContain('gate');
    expect(text).toContain('install: pip install lokahi');
    expect(text).toContain('every required module is available');
    const json = doctorJson(report) as { modules: Array<{ id: string; available: boolean }> };
    expect(json.modules.find((m) => m.id === 'gate')?.available).toBe(false);
  });
});

describe('the fail-closed runner', () => {
  it('propagates the gate exit code', async () => {
    const outcome = await runGate(['--policy', 'p.json'], async () => ({ code: 7, stdout: '', stderr: '' }));
    expect(outcome).toEqual({ code: 7 });
  });

  it('refuses with exit 2 and a named reason when the gate is not installed', async () => {
    const outcome = await runGate(['--policy', 'p.json'], async () => {
      throw Object.assign(new Error('spawn lokahi ENOENT'), { code: 'ENOENT' });
    });
    expect(outcome.code).toBe(2);
    expect(outcome.message).toContain('pip install lokahi');
    expect(outcome.message).toContain('Nothing was run');
  });

  it('refuses the same way when the decision model is not installed', async () => {
    const outcome = await runDecide(['--call', 'c.json'], async () => {
      throw Object.assign(new Error('spawn arniko-ddm ENOENT'), { code: 'ENOENT' });
    });
    expect(outcome.code).toBe(2);
    expect(outcome.message).toContain('arniko-ddm');
  });

  it('starts a real process with no shell and keeps its exit code', async () => {
    const result = await execNoShell(process.execPath, ['-e', 'process.stdout.write("out"); process.exit(3)']);
    expect(result.code).toBe(3);
    expect(result.stdout).toBe('out');
  });

  it('rejects, rather than reporting an exit code, when the binary does not exist', async () => {
    await expect(execNoShell('definitely-not-a-binary-arniko-xyz', [])).rejects.toMatchObject({ code: 'ENOENT' });
  });
});
