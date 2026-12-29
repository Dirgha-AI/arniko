/**
 * `arniko robotics gate` — a coverage-honest gate over a robotics package: an
 * exported ROS 2 package plus its JS/WASM and Python/LeRobot dependencies.
 *
 * Every family gets a coverage entry: a family with no artifact is `not_run`
 * with a reason, never clean. The verdict fails on an error finding, on an empty
 * target, or on a silent pass: a family that claims `checked` with no artifact.
 * With `outDir` the gate emits the SBOM, OpenVEX, optional signature and CSAF
 * record through `emit.ts`, then writes `robotics-gate.json`.
 */
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';
import {
  ROBOTICS_FAMILIES, RoboticsGateError, checkControllers, checkRos2Package, checkSrdf, checkUrdf, finding,
  type ControllerInfo, type RoboticsFamily, type RoboticsFinding, type RosPackageInfo, type UrdfModel,
} from './checks.js';
import { checkPackageJson, checkPyproject, checkPythonSource, checkRequirements, checkWasm, type WasmInfo } from './deps.js';
import { emitRoboticsArtifacts, type RoboticsEmissions } from './emit.js';
export { RoboticsGateError } from './checks.js';
export interface FamilyCoverage {
  family: RoboticsFamily;
  status: 'checked' | 'not_run';
  reason?: string;
  artifacts: string[];
  findings: number;
  silent_passes: number;
}
export interface RoboticsGateOptions {
  root: string;
  outDir?: string | undefined;
  signingKeyPem?: string | undefined;
  now?: Date | undefined;
  toolVersion?: string | undefined;
}
export interface RoboticsGateResult {
  schema: 'arniko.robotics_gate/v1';
  tool: { name: 'arniko'; version: string };
  target: string;
  timestamp: string;
  verdict: 'pass' | 'fail';
  silent_passes: number;
  silent_pass_rate: number;
  silent_pass_percent: number;
  coverage: FamilyCoverage[];
  findings: RoboticsFinding[];
  artifacts: {
    urdf: string[];
    srdf: string[];
    ros2_packages: RosPackageInfo[];
    controllers: ControllerInfo[];
    wasm: WasmInfo[];
    python: string[];
    js: string[];
  };
  emissions: RoboticsEmissions;
}
const SKIP_DIRS = new Set(['node_modules', '.git', 'target', 'dist', 'build', '.venv', 'venv', '__pycache__', '.next', 'coverage']);
const MAX_FILES = 5000;
const LOCKFILES = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock'];
function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}
function toolVersionFromPackage(): string {
  try { return (JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { version?: string }).version ?? '0.0.0'; } catch { return '0.0.0'; }
}
function walkFiles(root: string): string[] {
  const files: string[] = [];
  const visit = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.isSymbolicLink()) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) visit(full);
      } else if (entry.isFile()) {
        if (files.length >= MAX_FILES) throw new RoboticsGateError(`target has more than ${MAX_FILES} files; point the gate at one robotics package`);
        files.push(relative(root, full).split(sep).join('/'));
      }
    }
  };
  visit(root);
  return files;
}
function sibling(file: string, name: string): string {
  const dir = dirname(file);
  return dir === '.' ? name : `${dir}/${name}`;
}
export function silentPassCount(status: FamilyCoverage['status'], artifacts: readonly string[]): number {
  return status === 'checked' && artifacts.length === 0 ? 1 : 0;
}
export function countSilentPasses(records: readonly FamilyCoverage[]): number {
  return records.reduce((total, record) => total + silentPassCount(record.status, record.artifacts), 0);
}
export function gateVerdict(findings: readonly RoboticsFinding[], silentPasses: number): 'pass' | 'fail' {
  if (silentPasses > 0) return 'fail';
  return findings.some((item) => item.severity === 'error') ? 'fail' : 'pass';
}
export async function runRoboticsGate(options: RoboticsGateOptions): Promise<RoboticsGateResult> {
  const root = resolve(options.root);
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new RoboticsGateError(`target is not a directory: ${root}`);
  const now = options.now ?? new Date();
  if (Number.isNaN(now.getTime())) throw new RoboticsGateError('--now is not a valid ISO timestamp');
  const timestamp = now.toISOString();
  const toolVersion = options.toolVersion ?? toolVersionFromPackage();
  const files = walkFiles(root);
  const readText = (file: string): string => readFileSync(join(root, file), 'utf8');
  const urdfFiles = files.filter((file) => file.toLowerCase().endsWith('.urdf'));
  const srdfFiles = files.filter((file) => file.toLowerCase().endsWith('.srdf'));
  const packageXmlFiles = files.filter((file) => basename(file) === 'package.xml');
  const cmakeFiles = files.filter((file) => basename(file) === 'CMakeLists.txt');
  const yamlFiles = files.filter((file) => /\.ya?ml$/i.test(file));
  const reqFiles = files.filter((file) => /^requirements.*\.txt$/i.test(basename(file)));
  const pyprojectFiles = files.filter((file) => basename(file) === 'pyproject.toml');
  const pyFiles = files.filter((file) => file.toLowerCase().endsWith('.py'));
  const wasmFiles = files.filter((file) => file.toLowerCase().endsWith('.wasm'));
  const packageJsonFiles = files.filter((file) => basename(file) === 'package.json');
  const runs = new Map<RoboticsFamily, { artifacts: string[]; findings: RoboticsFinding[]; reason: string }>();
  const guard = (family: RoboticsFamily, run: () => void): void => {
    try {
      run();
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      const failed = finding(family, `${family}.check_failed`, `The ${family} check could not complete: ${detail}`, '.');
      const existing = runs.get(family);
      if (existing) existing.findings.push(failed);
      else runs.set(family, { artifacts: [], findings: [failed], reason: `check failed: ${detail}` });
    }
  };
  const urdfModels: UrdfModel[] = [];
  const urdfHashes = new Map<string, string>();
  guard('urdf', () => {
    const findings: RoboticsFinding[] = [];
    for (const file of urdfFiles) {
      urdfHashes.set(file, sha256Hex(readFileSync(join(root, file))));
      const parsed = checkUrdf(readText(file), file);
      if (parsed.model) urdfModels.push(parsed.model);
      findings.push(...parsed.findings);
    }
    runs.set('urdf', { artifacts: urdfFiles, findings, reason: 'no .urdf file in target' });
  });
  guard('srdf', () => {
    const findings: RoboticsFinding[] = [];
    for (const file of srdfFiles) findings.push(...checkSrdf(readText(file), file, urdfModels).findings);
    runs.set('srdf', { artifacts: srdfFiles, findings, reason: 'no .srdf file in target' });
  });
  const ros2Packages: RosPackageInfo[] = [];
  guard('ros2_package', () => {
    const findings: RoboticsFinding[] = [];
    for (const file of packageXmlFiles) {
      const cmakeRel = sibling(file, 'CMakeLists.txt');
      const cmake = cmakeFiles.includes(cmakeRel) ? readText(cmakeRel) : null;
      const parsed = checkRos2Package(readText(file), cmake, file);
      if (parsed.info) ros2Packages.push(parsed.info);
      findings.push(...parsed.findings);
    }
    const orphans = cmakeFiles.filter((file) => !packageXmlFiles.includes(sibling(file, 'package.xml')));
    for (const file of orphans) {
      findings.push(finding('ros2_package', 'ros2.package_xml_missing', 'CMakeLists.txt has no package.xml beside it.', file));
    }
    runs.set('ros2_package', { artifacts: [...packageXmlFiles, ...orphans], findings, reason: 'no ROS 2 package.xml or CMakeLists.txt in target' });
  });
  const controllers: ControllerInfo[] = [];
  guard('controllers', () => {
    const findings: RoboticsFinding[] = [];
    const artifacts: string[] = [];
    for (const file of yamlFiles) {
      const text = readText(file);
      if (!/ros__parameters|^\s*joint_limits\s*:/m.test(text)) continue;
      artifacts.push(file);
      const parsed = checkControllers(text, file, urdfModels);
      controllers.push(...parsed.controllers);
      findings.push(...parsed.findings);
    }
    runs.set('controllers', { artifacts, findings, reason: 'no ROS 2 controller YAML (ros__parameters or joint_limits) in target' });
  });
  guard('python_deps', () => {
    const findings: RoboticsFinding[] = [];
    for (const file of reqFiles) findings.push(...checkRequirements(readText(file), file).findings);
    for (const file of pyprojectFiles) findings.push(...checkPyproject(readText(file), file).findings);
    for (const file of pyFiles) findings.push(...checkPythonSource(readText(file), file).findings);
    runs.set('python_deps', {
      artifacts: [...reqFiles, ...pyprojectFiles, ...pyFiles],
      findings,
      reason: 'no requirements file, pyproject.toml or Python source in target',
    });
  });
  guard('js_deps', () => {
    const findings: RoboticsFinding[] = [];
    for (const file of packageJsonFiles) {
      const locks = LOCKFILES.map((name) => sibling(file, name)).filter((rel) => files.includes(rel));
      findings.push(...checkPackageJson(readText(file), file, locks).findings);
    }
    runs.set('js_deps', { artifacts: packageJsonFiles, findings, reason: 'no package.json in target' });
  });
  const wasmInfos: WasmInfo[] = [];
  guard('wasm', () => {
    const findings: RoboticsFinding[] = [];
    for (const file of wasmFiles) {
      const bytes = readFileSync(join(root, file));
      const parsed = checkWasm(bytes, file, sha256Hex(bytes));
      wasmInfos.push(parsed.info);
      findings.push(...parsed.findings);
    }
    runs.set('wasm', { artifacts: wasmFiles, findings, reason: 'no .wasm module in target' });
  });
  const coverage: FamilyCoverage[] = ROBOTICS_FAMILIES.map((family) => {
    const run = runs.get(family) ?? { artifacts: [], findings: [], reason: `no ${family} artifacts` };
    const status: FamilyCoverage['status'] = run.artifacts.length > 0 ? 'checked' : 'not_run';
    const record: FamilyCoverage = {
      family,
      status,
      artifacts: run.artifacts,
      findings: run.findings.length,
      silent_passes: silentPassCount(status, run.artifacts),
    };
    if (status === 'not_run') record.reason = run.reason;
    return record;
  });
  let allFindings: RoboticsFinding[] = ROBOTICS_FAMILIES.flatMap((family) => runs.get(family)?.findings ?? []);
  const totalArtifacts = coverage.reduce((sum, record) => sum + record.artifacts.length, 0);
  if (totalArtifacts === 0) {
    allFindings.push(finding('gate', 'gate.no_robotics_artifacts', 'No robotics artifacts were found in the target; nothing was checked.', '.'));
  }
  const silentPasses = countSilentPasses(coverage);
  let verdict = gateVerdict(allFindings, silentPasses);
  let emissions: RoboticsEmissions = { out_dir: null, sbom: null, openvex: null, openvex_signature: null, csaf: { status: 'not_run', reason: 'no --out directory: nothing was emitted' } };
  if (options.outDir) {
    const emitted = await emitRoboticsArtifacts({
      root,
      outDir: options.outDir,
      now,
      toolVersion,
      silentPasses,
      findings: allFindings,
      urdfFiles,
      urdfHashes,
      ros2Packages,
      wasmInfos,
      signingKeyPem: options.signingKeyPem,
    });
    allFindings = emitted.findings;
    verdict = emitted.verdict;
    emissions = emitted.emissions;
  }
  const familyCount = coverage.length;
  const result: RoboticsGateResult = {
    schema: 'arniko.robotics_gate/v1',
    tool: { name: 'arniko', version: toolVersion },
    target: root,
    timestamp,
    verdict,
    silent_passes: silentPasses,
    silent_pass_rate: familyCount === 0 ? 0 : silentPasses / familyCount,
    silent_pass_percent: familyCount === 0 ? 0 : (silentPasses / familyCount) * 100,
    coverage,
    findings: allFindings,
    artifacts: { urdf: urdfFiles, srdf: srdfFiles, ros2_packages: ros2Packages, controllers, wasm: wasmInfos, python: [...reqFiles, ...pyprojectFiles, ...pyFiles], js: packageJsonFiles },
    emissions,
  };
  if (options.outDir) writeFileSync(join(resolve(options.outDir), 'robotics-gate.json'), `${JSON.stringify(result, null, 2)}\n`);
  return result;
}
