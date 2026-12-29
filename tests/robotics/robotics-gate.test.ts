/**
 * The robotics gate: URDF, SRDF, ROS 2 package and controller checks, coverage
 * honesty, verdict and CLI exit codes.
 *
 * Every family runs on a clean artifact and on a broken one, so a check that
 * stops finding its defect fails here. The gate tests pin the property the gate
 * exists for: an absent family is `not_run` with a reason, and a family that
 * claims `checked` with no artifact is a silent pass that fails the gate.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { checkControllers, checkRos2Package, checkSrdf, checkUrdf, type RoboticsFinding, type UrdfModel } from '../../src/robotics/checks.js';
import { handleRoboticsCommand } from '../../src/robotics/cli.js';
import { countSilentPasses, gateVerdict, runRoboticsGate, type FamilyCoverage } from '../../src/robotics/gate.js';
const VALID_URDF = `<robot name="dex_arm_01_test">
  <link name="base_link"/><link name="link_1"/><link name="link_2"/>
  <joint name="shoulder_pan" type="revolute"><parent link="base_link"/><child link="link_1"/><limit lower="-2.6" upper="2.6" effort="120" velocity="6.3"/></joint>
  <joint name="elbow" type="revolute"><parent link="link_1"/><child link="link_2"/><limit lower="-2.0" upper="2.0" effort="42" velocity="6.3"/></joint>
</robot>`;
const VALID_SRDF = '<robot name="dex_arm_01_test"><group name="arm"><chain base_link="base_link" tip_link="link_2"/><joint name="shoulder_pan"/><joint name="elbow"/></group><group_state name="home" group="arm"><joint name="shoulder_pan" value="0"/><joint name="elbow" value="0"/></group_state></robot>';
const VALID_PACKAGE_XML = '<package format="3"><name>dex_arm_01_description</name><version>0.1.0</version><description>Dex Arm 01 ROS 2 export</description><maintainer email="robotics@dirgha.example">Dirgha Robotics</maintainer><license>Apache-2.0</license><buildtool_depend>ament_cmake</buildtool_depend><depend>rclcpp</depend></package>';
const VALID_CMAKE = 'cmake_minimum_required(VERSION 3.8)\nproject(dex_arm_01_description)\nfind_package(ament_cmake REQUIRED)\nament_package()\n';
const VALID_CONTROLLERS = `controller_manager:
  ros__parameters: { update_rate: 100 }
arm_controller:
  ros__parameters:
    type: joint_trajectory_controller/JointTrajectoryController
    joints: [shoulder_pan, elbow]
    command_interfaces: [position]
    state_interfaces: [position, velocity]
joint_limits:
  shoulder_pan: { has_velocity_limits: true, max_velocity: 6.3, has_effort_limits: true, max_effort: 120.0, has_position_limits: true, min_position: -2.6, max_position: 2.6 }
  elbow: { has_velocity_limits: true, max_velocity: 6.3, has_effort_limits: true, max_effort: 42.0, has_position_limits: true, min_position: -2.0, max_position: 2.0 }
`;
const FIXED_NOW = new Date('2026-12-29T12:00:00.000Z');
const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-robotics-'));
  dirs.push(dir);
  return dir;
}
function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
}
function fixture(): string {
  const dir = scratch();
  writeTree(dir, {
    'urdf/robot.urdf': VALID_URDF,
    'urdf/robot.srdf': VALID_SRDF,
    'ros2/dex_arm_01_description/package.xml': VALID_PACKAGE_XML,
    'ros2/dex_arm_01_description/CMakeLists.txt': VALID_CMAKE,
    'config/controllers.yaml': VALID_CONTROLLERS,
  });
  return dir;
}
function models(): UrdfModel[] {
  const parsed = checkUrdf(VALID_URDF, 'robot.urdf');
  return parsed.model ? [parsed.model] : [];
}
describe('robotics check families', () => {
  it('parses URDF joint limits and reports missing, duplicate, invalid and dangling references', () => {
    const good = checkUrdf(VALID_URDF, 'robot.urdf');
    expect(good.findings).toEqual([]);
    expect(good.model?.joints.map((joint) => joint.name)).toEqual(['shoulder_pan', 'elbow']);
    const bad = checkUrdf(
      `<robot name="bad"><link name="a"/><link name="b"/>
        <joint name="j1" type="revolute"><parent link="a"/><child link="b"/></joint>
        <joint name="j1" type="revolute"><parent link="a"/><child link="ghost"/><limit lower="1" upper="0" effort="0" velocity="0"/><mimic joint="nope"/></joint>
      </robot>`,
      'bad.urdf',
    );
    expect(bad.findings.map((item) => item.code)).toEqual(expect.arrayContaining(['urdf.joint_limit_missing', 'urdf.duplicate_joint', 'urdf.unknown_link', 'urdf.joint_limit_invalid', 'urdf.mimic_unknown']));
  });
  it('checks SRDF group and state references against the URDF', () => {
    expect(checkSrdf(VALID_SRDF, 'robot.srdf', models()).findings).toEqual([]);
    const bad = checkSrdf(
      '<robot name="dex_arm_01_test"><group name="arm"><chain base_link="base_link" tip_link="ghost_link"/><joint name="ghost_joint"/></group><group_state name="home" group="arm"><joint name="elbow" value="nan"/></group_state></robot>',
      'bad.srdf',
      models(),
    );
    expect(bad.findings.map((item) => item.code)).toEqual(expect.arrayContaining(['srdf.unknown_reference', 'srdf.invalid_state_value']));
    expect(checkSrdf('<robot name="other"/>', 'x.srdf', models()).findings.map((item) => item.code)).toContain('srdf.urdf_missing');
  });
  it('requires ROS 2 package metadata, an ament build tool dependency and a complete CMakeLists', () => {
    expect(checkRos2Package(VALID_PACKAGE_XML, VALID_CMAKE, 'package.xml').findings).toEqual([]);
    const bad = checkRos2Package('<package format="3"><name>bad_pkg</name><version>1.0</version></package>', null, 'package.xml');
    expect(bad.findings.map((item) => item.code)).toEqual(expect.arrayContaining(['ros2.package_metadata_missing', 'ros2.invalid_version', 'ros2.buildtool_depend_missing']));
    expect(checkRos2Package(VALID_PACKAGE_XML, null, 'package.xml').findings.map((item) => item.code)).toContain('ros2.cmake_missing');
    expect(checkRos2Package(VALID_PACKAGE_XML, 'project(x)\n', 'package.xml').findings.map((item) => item.code)).toContain('ros2.cmake_incomplete');
  });
  it('checks controller joints and joint_limits against the URDF', () => {
    const good = checkControllers(VALID_CONTROLLERS, 'controllers.yaml', models());
    expect(good.findings).toEqual([]);
    expect(good.controllers).toEqual([
      { file: 'controllers.yaml', name: 'arm_controller', type: 'joint_trajectory_controller/JointTrajectoryController', joints: ['shoulder_pan', 'elbow'] },
    ]);
    const bad = checkControllers(
      'arm_controller:\n  ros__parameters:\n    joints: [shoulder_pan, ghost]\njoint_limits:\n  elbow: { has_velocity_limits: true, has_effort_limits: true }\n  shoulder_pan: { has_velocity_limits: false }\n',
      'bad.yaml',
      models(),
    );
    const codes = bad.findings.map((item) => item.code);
    expect(codes).toContain('controllers.unknown_joint');
    expect(codes.filter((code) => code === 'controllers.unbounded_joint_limit').length).toBeGreaterThanOrEqual(3);
  });
});
describe('robotics gate coverage and verdict', () => {
  it('passes a clean package with every present family checked and zero silent passes', async () => {
    const result = await runRoboticsGate({ root: fixture(), now: FIXED_NOW });
    expect(result.verdict).toBe('pass');
    expect(result.findings).toEqual([]);
    expect(result.coverage.map((record) => [record.family, record.status])).toEqual([
      ['js_deps', 'not_run'],
      ['wasm', 'not_run'],
      ['python_deps', 'not_run'],
      ['urdf', 'checked'],
      ['srdf', 'checked'],
      ['ros2_package', 'checked'],
      ['controllers', 'checked'],
    ]);
    expect(result.silent_passes).toBe(0);
    expect(result.silent_pass_rate).toBe(0);
    expect(result.artifacts.ros2_packages[0]?.name).toBe('dex_arm_01_description');
  });
  it('fails a package with a broken artifact and reports absent families as not_run with a reason', async () => {
    const dir = scratch();
    writeTree(dir, { 'robot.urdf': VALID_URDF.replace('effort="120"', '') });
    const result = await runRoboticsGate({ root: dir });
    expect(result.verdict).toBe('fail');
    expect(result.findings.map((item) => item.code)).toContain('urdf.joint_limit_missing');
    const srdf = result.coverage.find((record) => record.family === 'srdf');
    expect(srdf?.status).toBe('not_run');
    expect(srdf?.reason).toMatch(/no \.srdf/);
    expect(srdf?.silent_passes).toBe(0);
    expect(result.silent_passes).toBe(0);
  });
  it('fails an empty target and counts a claimed check without artifacts as a silent pass', async () => {
    const empty = await runRoboticsGate({ root: scratch() });
    expect(empty.verdict).toBe('fail');
    expect(empty.findings.map((item) => item.code)).toEqual(['gate.no_robotics_artifacts']);
    expect(empty.coverage.every((record) => record.status === 'not_run' && typeof record.reason === 'string')).toBe(true);
    expect(empty.silent_passes).toBe(0);
    const silent: FamilyCoverage = { family: 'urdf', status: 'checked', artifacts: [], findings: 0, silent_passes: 1 };
    expect(countSilentPasses([silent])).toBe(1);
    expect(gateVerdict([], 1)).toBe('fail');
    expect(gateVerdict([], 0)).toBe('pass');
    const error: RoboticsFinding = { code: 'x', family: 'urdf', severity: 'error', message: 'm', file: 'f' };
    expect(gateVerdict([error], 0)).toBe('fail');
  });
});
describe('arniko robotics CLI', () => {
  it('exits 0 on a pass, 1 on a fail and 2 on a usage or input error', async () => {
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
    expect(errs.length).toBeGreaterThanOrEqual(4);
    lines.length = 0;
    expect(await handleRoboticsCommand(['gate', '--help'], io)).toBe(0);
    expect(lines.join('\n')).toContain('arniko robotics gate');
  });
});