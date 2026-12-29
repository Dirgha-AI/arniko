/**
 * Robotics gate PR 2: JS/WASM and Python/LeRobot dependency checks, the
 * seven-family coverage run, and emissions (validated CycloneDX 1.6 SBOM,
 * signed OpenVEX, honest CSAF record, robotics-gate.json).
 */
import { createHash, generateKeyPairSync, verify as cryptoVerify } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { validateCycloneDxDocument } from '../../src/compliance/sbom/index.js';
import { checkPackageJson, checkPyproject, checkPythonSource, checkRequirements, checkWasm } from '../../src/robotics/deps.js';
import { handleRoboticsCommand } from '../../src/robotics/cli.js';
import { runRoboticsGate } from '../../src/robotics/gate.js';
import { probeVexEngine, verifyVexAttestation, type CsafVexAttestation } from '../../src/vex/index.js';
const WASM = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const sha256 = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex');
const FIXED_NOW = new Date('2026-12-29T12:00:00.000Z');
const URDF = '<robot name="dex_arm_01_test"><link name="base_link"/><link name="link_1"/><joint name="J1" type="revolute"><parent link="base_link"/><child link="link_1"/><limit lower="-1.5" upper="1.5" effort="42" velocity="6.3"/></joint></robot>';
const SRDF = '<robot name="dex_arm_01_test"><group name="arm"><chain base_link="base_link" tip_link="link_1"/></group><group_state name="home" group="arm"><joint name="J1" value="0"/></group_state></robot>';
const PACKAGE_XML = '<package format="3"><name>dex_arm_01_description</name><version>1.0.0</version><maintainer email="robotics@dirgha.example">Dirgha Robotics</maintainer><license>Apache-2.0</license><buildtool_depend>ament_cmake</buildtool_depend></package>';
const CMAKE = 'cmake_minimum_required(VERSION 3.8)\nproject(dex_arm_01_description)\nfind_package(ament_cmake REQUIRED)\nament_package()\n';
const CONTROLLERS = 'arm_controller:\n  ros__parameters:\n    joints: [J1]\njoint_limits:\n  J1: { has_velocity_limits: true, max_velocity: 6.3, has_effort_limits: true, max_effort: 42.0 }\n';
const REQUIREMENTS = 'lerobot==0.3.3\ntorch==2.6.0\ntransformers==4.49.0\nsafetensors==0.5.3\nhuggingface-hub==0.29.1\nnumpy>=1.26\n';
const PYPROJECT = '[project]\nname = "dex-arm-policy"\ndependencies = ["lerobot==0.3.3", "torch==2.6.0"]\n[tool.poetry.dependencies]\npython = "^3.11"\ntransformers = "4.49.0"\n';
const PACKAGE_JSON = JSON.stringify({ name: 'dex-arm-01', version: '0.1.0', dependencies: { '@mujoco/mujoco': '3.17.0', three: '0.170.0' } });
const LOCKFILE = JSON.stringify({ name: 'dex-arm-01', version: '0.1.0', lockfileVersion: 3, packages: {} });
const FILES: Record<string, string | Buffer> = {
  'urdf/robot.urdf': URDF,
  'urdf/robot.srdf': SRDF,
  'ros2/package.xml': PACKAGE_XML,
  'ros2/CMakeLists.txt': CMAKE,
  'config/controllers.yaml': CONTROLLERS,
  'policy/requirements.txt': REQUIREMENTS,
  'policy/pyproject.toml': PYPROJECT,
  'policy/run_policy.py': 'from transformers import AutoModel\nmodel = AutoModel.from_pretrained("salik/dex-arm-01-act")\n',
  'web/package.json': PACKAGE_JSON,
  'web/package-lock.json': LOCKFILE,
  'web/policy.wasm': WASM,
};
const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-robotics-deps-'));
  dirs.push(dir);
  return dir;
}
function writeTree(root: string, files: Record<string, string | Buffer>): void {
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
}
function fixture(overrides: Record<string, string | Buffer> = {}): string {
  const dir = scratch();
  writeTree(dir, { ...FILES, ...overrides });
  return dir;
}
describe('robotics dependency and WASM checks', () => {
  it('flags unpinned LeRobot and PyTorch dependencies and trust_remote_code', () => {
    const good = checkRequirements(REQUIREMENTS, 'requirements.txt');
    expect(good.findings).toEqual([]);
    expect(good.checked).toBe(5);
    expect(good.pinned).toContain('lerobot==0.3.3');
    const bad = checkRequirements('lerobot>=0.3.0\ntorch\ntorchvision==0.21.0\n', 'requirements.txt');
    expect(bad.findings.map((item) => item.code)).toEqual(['pydeps.unpinned_dependency', 'pydeps.unpinned_dependency']);
    expect(bad.checked).toBe(2);
    const pyprojectGood = checkPyproject(PYPROJECT, 'pyproject.toml');
    expect(pyprojectGood.findings).toEqual([]);
    expect(pyprojectGood.pinned).toEqual(expect.arrayContaining(['lerobot==0.3.3', 'torch==2.6.0', 'transformers==4.49.0']));
    expect(checkPyproject('[project]\nname="x"\ndependencies=["transformers>=4.49"]\n', 'pyproject.toml').findings.map((item) => item.code)).toContain('pydeps.unpinned_dependency');
    expect(checkPythonSource('model = AutoModel.from_pretrained("x", trust_remote_code=True)\n', 'run.py').findings.map((item) => item.code)).toEqual(['pydeps.trust_remote_code']);
  });
  it('checks robotics package.json pins, the lockfile and WASM headers', () => {
    const good = checkPackageJson(PACKAGE_JSON, 'package.json', ['package-lock.json']);
    expect(good.findings).toEqual([]);
    expect(good.pinned).toEqual(['@mujoco/mujoco@3.17.0', 'three@0.170.0']);
    const bad = checkPackageJson('{"dependencies":{"@mujoco/mujoco":"^3.17.0"}}', 'package.json', []);
    expect(bad.findings.map((item) => item.code)).toEqual(['js.unpinned_dependency', 'js.lockfile_missing']);
    const hash = sha256(WASM);
    const ok = checkWasm(WASM, 'a.wasm', hash);
    expect(ok.findings).toEqual([]);
    expect(ok.info).toEqual({ file: 'a.wasm', bytes: 8, sha256: hash });
    expect(checkWasm(Buffer.from('not wasm'), 'b.wasm', 'x').findings.map((item) => item.code)).toEqual(['wasm.invalid_header']);
    const overrun = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x10, 0x00]);
    expect(checkWasm(overrun, 'c.wasm', 'x').findings.map((item) => item.code)).toEqual(['wasm.invalid_section']);
  });
});
describe('robotics gate with all seven families', () => {
  it('passes a clean robotics package with every family checked and zero silent passes', async () => {
    const result = await runRoboticsGate({ root: fixture(), now: FIXED_NOW });
    expect(result.verdict).toBe('pass');
    expect(result.findings).toEqual([]);
    expect(result.coverage.map((record) => [record.family, record.status])).toEqual([
      ['js_deps', 'checked'],
      ['wasm', 'checked'],
      ['python_deps', 'checked'],
      ['urdf', 'checked'],
      ['srdf', 'checked'],
      ['ros2_package', 'checked'],
      ['controllers', 'checked'],
    ]);
    expect(result.silent_passes).toBe(0);
    expect(result.artifacts.ros2_packages[0]?.name).toBe('dex_arm_01_description');
    expect(result.artifacts.wasm[0]?.sha256).toBe(sha256(WASM));
  });
  it('fails a package with a broken dependency and reports absent families as not_run with a reason', async () => {
    const dir = scratch();
    writeTree(dir, { 'robot.urdf': URDF, 'policy/requirements.txt': 'lerobot>=0.3.0\n' });
    const result = await runRoboticsGate({ root: dir });
    expect(result.verdict).toBe('fail');
    expect(result.findings.map((item) => item.code)).toContain('pydeps.unpinned_dependency');
    const wasm = result.coverage.find((record) => record.family === 'wasm');
    expect(wasm?.status).toBe('not_run');
    expect(wasm?.reason).toMatch(/no \.wasm/);
    expect(wasm?.silent_passes).toBe(0);
    expect(result.silent_passes).toBe(0);
  });
});
describe('robotics gate emissions', () => {
  it('emits a validated CycloneDX SBOM, signed OpenVEX, CSAF record and gate result', async () => {
    const dir = fixture({ 'policy/requirements.txt': 'lerobot>=0.3.0\ntorch==2.6.0\n' });
    const out = scratch();
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const result = await runRoboticsGate({ root: dir, outDir: out, signingKeyPem: pem, now: FIXED_NOW });
    expect(result.verdict).toBe('fail');
    expect(result.emissions).toMatchObject({
      out_dir: out,
      sbom: 'robotics-sbom.cdx.json',
      openvex: 'robotics-vex.openvex.json',
      openvex_signature: 'robotics-vex.openvex.json.sig',
    });
    const sbom = JSON.parse(readFileSync(join(out, 'robotics-sbom.cdx.json'), 'utf8'));
    expect(sbom.specVersion).toBe('1.6');
    expect(validateCycloneDxDocument(sbom)).toEqual([]);
    const components = sbom.components as Array<{ name: string; version: string; properties?: Array<{ name: string; value: string }> }>;
    expect(components.some((c) => c.name === 'policy.wasm' && c.properties?.some((p) => p.name === 'arniko:robotics:sha256' && p.value === sha256(WASM)))).toBe(true);
    expect(components.some((c) => c.name === 'dex_arm_01_description' && c.version === '1.0.0')).toBe(true);
    expect(sbom.metadata.properties).toEqual(
      expect.arrayContaining([
        { name: 'arniko:robotics:gate', value: 'arniko.robotics_gate/v1' },
        { name: 'arniko:robotics:verdict', value: 'fail' },
        { name: 'arniko:robotics:silent-passes', value: '0' },
      ]),
    );
    const vexText = readFileSync(join(out, 'robotics-vex.openvex.json'), 'utf8');
    const vex = JSON.parse(vexText);
    expect(vex['@context']).toBe('https://openvex.dev/ns/v0.2.0');
    expect(vex.statements.length).toBe(result.findings.length);
    expect(vex.statements[0].status).toBe('affected');
    expect(vex.statements[0].action_statement.length).toBeGreaterThan(0);
    const sig = JSON.parse(readFileSync(join(out, 'robotics-vex.openvex.json.sig'), 'utf8'));
    expect(sig.algorithm).toBe('ed25519');
    expect(sig.sha256).toBe(sha256(vexText));
    expect(cryptoVerify(null, Buffer.from(vexText, 'utf8'), publicKey, Buffer.from(sig.signature, 'base64'))).toBe(true);
    expect(cryptoVerify(null, Buffer.from(`${vexText} `, 'utf8'), publicKey, Buffer.from(sig.signature, 'base64'))).toBe(false);
    // The CSAF record is written only when the native VEX engine is built: the
    // node 22/24 legs run without the addon and report not_run with a reason,
    // the native-binding job builds it and gets the signed attestation.
    const engine = probeVexEngine();
    if (engine.available) {
      expect(result.emissions.csaf).toEqual({ status: 'written', file: 'robotics-vex.csaf.json' });
      const csafText = readFileSync(join(out, 'robotics-vex.csaf.json'), 'utf8');
      const csaf = JSON.parse(csafText) as CsafVexAttestation;
      expect(csaf.csaf_version).toBe('2.0');
      expect(csaf.vex_statements.length).toBe(result.findings.length);
      expect(csaf.vex_statements[0]?.status).toBe('affected');
      const verification = verifyVexAttestation(csafText);
      expect(verification.valid).toBe(true);
    } else {
      expect(result.emissions.csaf.status).toBe('not_run');
      expect(result.emissions.csaf.reason?.length).toBeGreaterThan(0);
      expect(existsSync(join(out, 'robotics-vex.csaf.json'))).toBe(false);
    }
    const written = JSON.parse(readFileSync(join(out, 'robotics-gate.json'), 'utf8'));
    expect(written.schema).toBe('arniko.robotics_gate/v1');
    expect(written.verdict).toBe('fail');
  });
  it('refuses a signing key that is not Ed25519', async () => {
    const dir = fixture();
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    await expect(runRoboticsGate({ root: dir, outDir: scratch(), signingKeyPem: pem })).rejects.toThrow(/Ed25519/);
  });
});
describe('arniko robotics CLI with emissions', () => {
  it('writes emissions with --out and --signing-key, and exits 0, 1 or 2', async () => {
    const goodDir = fixture();
    const badDir = scratch();
    const lines: string[] = [];
    const errs: string[] = [];
    const io = { out: (line: string) => lines.push(line), err: (line: string) => errs.push(line) };
    expect(await handleRoboticsCommand(['gate', goodDir, '--json'], io)).toBe(0);
    expect(JSON.parse(lines.join('\n')).verdict).toBe('pass');
    expect(await handleRoboticsCommand(['gate', badDir], io)).toBe(1);
    expect(await handleRoboticsCommand(['gate'], io)).toBe(2);
    expect(await handleRoboticsCommand(['gate', goodDir, '--bogus'], io)).toBe(2);
    expect(await handleRoboticsCommand(['nope'], io)).toBe(2);
    expect(await handleRoboticsCommand(['gate', join(badDir, 'missing')], io)).toBe(2);
    expect(await handleRoboticsCommand(['gate', goodDir, '--signing-key', join(badDir, 'missing.pem')], io)).toBe(2);
    expect(errs.length).toBeGreaterThanOrEqual(5);
    const { privateKey } = generateKeyPairSync('ed25519');
    const keyPath = join(badDir, 'key.pem');
    writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());
    const outDir = join(badDir, 'out');
    expect(await handleRoboticsCommand(['gate', goodDir, '--out', outDir, '--signing-key', keyPath], io)).toBe(0);
    expect(existsSync(join(outDir, 'robotics-sbom.cdx.json'))).toBe(true);
    expect(existsSync(join(outDir, 'robotics-vex.openvex.json.sig'))).toBe(true);
    lines.length = 0;
    expect(await handleRoboticsCommand(['gate', '--help'], io)).toBe(0);
    expect(lines.join('\n')).toContain('arniko robotics gate');
  });
});
