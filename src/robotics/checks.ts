/**
 * Deterministic checks for an exported ROS 2 robotics package: URDF, SRDF,
 * package.xml with CMakeLists.txt, and controller YAML. Each check is a pure
 * function over file contents and returns findings with a stable code; an
 * absent artifact is never a pass (`gate.ts` records it `not_run`).
 */
import { XMLParser } from 'fast-xml-parser';
import { parse as parseYaml } from 'yaml';
export type RoboticsFamily = 'js_deps' | 'wasm' | 'python_deps' | 'urdf' | 'srdf' | 'ros2_package' | 'controllers';
export type FindingFamily = RoboticsFamily | 'gate';
export const ROBOTICS_FAMILIES: readonly RoboticsFamily[] = ['js_deps', 'wasm', 'python_deps', 'urdf', 'srdf', 'ros2_package', 'controllers'];
export class RoboticsGateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RoboticsGateError';
  }
}
export interface RoboticsFinding {
  code: string;
  family: FindingFamily;
  severity: 'error' | 'warning';
  message: string;
  file: string;
  detail?: string;
}
export function finding(family: FindingFamily, code: string, message: string, file: string, detail?: string): RoboticsFinding {
  const result: RoboticsFinding = { code, family, severity: 'error', message, file };
  if (detail !== undefined) result.detail = detail;
  return result;
}
function collector(family: FindingFamily, file: string): { findings: RoboticsFinding[]; add: (code: string, message: string, detail?: string) => void } {
  const findings: RoboticsFinding[] = [];
  return { findings, add: (code, message, detail) => findings.push(finding(family, code, message, file, detail)) };
}
const xmlParser = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: '@_', trimValues: true, parseTagValue: false });
type Dict = Record<string, unknown>;
function asRecord(value: unknown): Dict | null { return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Dict) : null; }
function asArray(value: unknown): unknown[] { return value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]; }
function attr(record: Dict | null, name: string): string { const raw = record ? record[`@_${name}`] : undefined; return raw === undefined || raw === null ? '' : String(raw).trim(); }
function textOf(value: unknown): string {
  if (typeof value === 'string' || typeof value === 'number') return String(value).trim();
  const record = asRecord(value);
  return record && record['#text'] !== undefined ? textOf(record['#text']) : '';
}
function finite(value: unknown): number | null { if (value === undefined || value === null || value === '') return null; const n = Number(value); return Number.isFinite(n) ? n : null; }
export interface UrdfJoint { name: string; type: string; lower: number | null; upper: number | null; effort: number | null; velocity: number | null }
export interface UrdfModel { file: string; name: string; links: string[]; joints: UrdfJoint[] }
const ACTUATED_JOINTS = new Set(['revolute', 'prismatic', 'continuous']);
export function checkUrdf(text: string, file: string): { model: UrdfModel | null; findings: RoboticsFinding[] } {
  const { findings, add } = collector('urdf', file);
  let doc: unknown;
  try { doc = xmlParser.parse(text); } catch (error) {
    add('urdf.parse_error', `URDF could not be parsed: ${error instanceof Error ? error.message : String(error)}`);
    return { model: null, findings };
  }
  const robot = asRecord(asRecord(doc)?.robot);
  if (!robot) { add('urdf.missing_robot', 'URDF has no <robot> element.'); return { model: null, findings }; }
  const name = attr(robot, 'name');
  if (!name) add('urdf.missing_name', 'URDF <robot> has no name attribute.');
  const links = asArray(robot.link).map((entry) => attr(asRecord(entry), 'name')).filter((link): link is string => link.length > 0);
  const linkSet = new Set(links);
  if (links.length === 0) add('urdf.no_links', 'URDF declares no <link> elements.');
  const jointEntries = asArray(robot.joint);
  if (jointEntries.length === 0) add('urdf.no_joints', 'URDF declares no <joint> elements.');
  const joints: UrdfJoint[] = [];
  const jointNames = new Set<string>();
  const mimics: Array<{ joint: string; target: string }> = [];
  for (const entry of jointEntries) {
    const joint = asRecord(entry);
    if (!joint) continue;
    const jointName = attr(joint, 'name');
    const type = attr(joint, 'type') || 'unknown';
    if (!jointName) { add('urdf.joint_name_missing', 'A <joint> element has no name.'); continue; }
    if (jointNames.has(jointName)) add('urdf.duplicate_joint', `Joint ${jointName} is declared more than once.`, jointName);
    jointNames.add(jointName);
    for (const role of ['parent', 'child'] as const) {
      const side = asRecord(joint[role]);
      const linkName = side ? attr(side, 'link') : '';
      if (!linkName) add('urdf.unknown_link', `Joint ${jointName} has no ${role} link.`, jointName);
      else if (links.length > 0 && !linkSet.has(linkName)) add('urdf.unknown_link', `Joint ${jointName} ${role} link ${linkName} is not a declared link.`, `${jointName}:${linkName}`);
    }
    const mimic = asRecord(joint.mimic);
    if (mimic) mimics.push({ joint: jointName, target: attr(mimic, 'joint') });
    let lower: number | null = null;
    let upper: number | null = null;
    let effort: number | null = null;
    let velocity: number | null = null;
    if (ACTUATED_JOINTS.has(type)) {
      const limit = asRecord(joint.limit);
      const missing: string[] = [];
      if (!limit) missing.push('limit');
      else {
        effort = finite(attr(limit, 'effort'));
        velocity = finite(attr(limit, 'velocity'));
        if (type !== 'continuous') {
          lower = finite(attr(limit, 'lower'));
          upper = finite(attr(limit, 'upper'));
          if (lower === null || upper === null) missing.push('lower/upper');
        }
        if (effort === null) missing.push('effort');
        if (velocity === null) missing.push('velocity');
      }
      if (missing.length > 0) add('urdf.joint_limit_missing', `Joint ${jointName} (${type}) is missing ${missing.join(', ')}.`, jointName);
      else {
        const invalid: string[] = [];
        if (type !== 'continuous' && lower !== null && upper !== null && !(lower < upper)) invalid.push('lower < upper');
        if (effort !== null && !(effort > 0)) invalid.push('effort > 0');
        if (velocity !== null && !(velocity > 0)) invalid.push('velocity > 0');
        if (invalid.length > 0) add('urdf.joint_limit_invalid', `Joint ${jointName} limit fails ${invalid.join(', ')}.`, jointName);
      }
    }
    joints.push({ name: jointName, type, lower, upper, effort, velocity });
  }
  for (const mimic of mimics) if (!mimic.target || mimic.target === mimic.joint || !jointNames.has(mimic.target)) add('urdf.mimic_unknown', `Joint ${mimic.joint} mimics ${mimic.target || 'nothing'}, which is not another declared joint.`, `${mimic.joint}->${mimic.target || 'none'}`);
  return { model: { file, name, links, joints }, findings };
}
export function checkSrdf(text: string, file: string, urdfModels: readonly UrdfModel[]): { findings: RoboticsFinding[]; groups: number } {
  const { findings, add } = collector('srdf', file);
  let doc: unknown;
  try { doc = xmlParser.parse(text); } catch (error) {
    add('srdf.parse_error', `SRDF could not be parsed: ${error instanceof Error ? error.message : String(error)}`);
    return { findings, groups: 0 };
  }
  const robot = asRecord(asRecord(doc)?.robot);
  if (!robot) { add('srdf.missing_robot', 'SRDF has no <robot> element.'); return { findings, groups: 0 }; }
  const robotName = attr(robot, 'name');
  const model = urdfModels.find((candidate) => candidate.name === robotName) ?? (robotName.length === 0 && urdfModels.length === 1 ? urdfModels[0] : undefined);
  if (!model) {
    add('srdf.urdf_missing', `SRDF names robot ${robotName || '(unnamed)'} but no matching URDF is in the target.`, robotName);
    return { findings, groups: 0 };
  }
  const links = new Set(model.links);
  const joints = new Set(model.joints.map((joint) => joint.name));
  const checkReference = (kind: 'link' | 'joint', name: string, context: string): void => {
    if (name && !(kind === 'link' ? links : joints).has(name)) {
      add('srdf.unknown_reference', `SRDF ${context} references ${kind} ${name}, which ${model.file} does not declare.`, `${context}:${kind}:${name}`);
    }
  };
  const checkState = (rawState: unknown): void => {
    const state = asRecord(rawState);
    if (!state) return;
    const stateName = attr(state, 'name') || 'unnamed';
    for (const rawJoint of asArray(state.joint)) {
      const joint = asRecord(rawJoint);
      if (!joint) continue;
      const jointName = attr(joint, 'name');
      checkReference('joint', jointName, `group_state ${stateName}`);
      if (finite(attr(joint, 'value')) === null) {
        add('srdf.invalid_state_value', `group_state ${stateName} gives joint ${jointName || '(unnamed)'} no finite value.`, `${stateName}:${jointName}`);
      }
    }
  };
  let groups = 0;
  for (const rawGroup of asArray(robot.group)) {
    const group = asRecord(rawGroup);
    if (!group) continue;
    groups += 1;
    const groupName = attr(group, 'name') || 'unnamed';
    for (const rawChain of asArray(group.chain)) {
      const chain = asRecord(rawChain);
      if (!chain) continue;
      checkReference('link', attr(chain, 'base_link'), `group ${groupName} chain base`);
      checkReference('link', attr(chain, 'tip_link'), `group ${groupName} chain tip`);
    }
    for (const rawJoint of asArray(group.joint)) checkReference('joint', attr(asRecord(rawJoint), 'name'), `group ${groupName}`);
    for (const rawLink of asArray(group.link)) checkReference('link', attr(asRecord(rawLink), 'name'), `group ${groupName}`);
    for (const rawState of asArray(group.group_state)) checkState(rawState);
  }
  for (const rawState of asArray(robot.group_state)) checkState(rawState);
  return { findings, groups };
}
export interface RosPackageInfo { file: string; name: string; version: string; license: string; buildtoolDepend: string[] }
export function checkRos2Package(packageXml: string, cmakeLists: string | null, file: string): { info: RosPackageInfo | null; findings: RoboticsFinding[] } {
  const { findings, add } = collector('ros2_package', file);
  let doc: unknown;
  try {
    doc = xmlParser.parse(packageXml);
  } catch (error) {
    add('ros2.package_parse_error', `package.xml could not be parsed: ${error instanceof Error ? error.message : String(error)}`);
    return { info: null, findings };
  }
  const pkg = asRecord(asRecord(doc)?.package);
  if (!pkg) {
    add('ros2.package_parse_error', 'package.xml has no <package> element.');
    return { info: null, findings };
  }
  const name = textOf(pkg.name);
  const version = textOf(pkg.version);
  const license = asArray(pkg.license).map(textOf).filter(Boolean).join(', ');
  const maintainers = asArray(pkg.maintainer).map(textOf).filter(Boolean);
  const missing = [!name && 'name', !version && 'version', !license && 'license', maintainers.length === 0 && 'maintainer'].filter(Boolean);
  if (missing.length > 0) add('ros2.package_metadata_missing', `package.xml is missing ${missing.join(', ')}.`);
  if (version && !/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(version)) {
    add('ros2.invalid_version', `package.xml version ${version} is not semver.`, version);
  }
  const buildtoolDepend = asArray(pkg.buildtool_depend).map(textOf).filter(Boolean);
  if (!buildtoolDepend.some((dep) => dep.startsWith('ament_'))) {
    add('ros2.buildtool_depend_missing', 'package.xml declares no ament_ build tool dependency.');
  }
  if (buildtoolDepend.some((dep) => dep.startsWith('ament_cmake'))) {
    if (cmakeLists === null) add('ros2.cmake_missing', 'package.xml builds with ament_cmake but no CMakeLists.txt sits beside it.');
    else if (!/\bproject\s*\(/.test(cmakeLists) || !/\bament_package\s*\(/.test(cmakeLists)) {
      add('ros2.cmake_incomplete', 'CMakeLists.txt must call project() and ament_package().');
    }
  }
  return { info: name ? { file, name, version: version || '0.0.0', license, buildtoolDepend } : null, findings };
}
export interface ControllerInfo { file: string; name: string; type: string; joints: string[] }
export function checkControllers(text: string, file: string, urdfModels: readonly UrdfModel[]): { controllers: ControllerInfo[]; findings: RoboticsFinding[] } {
  const { findings, add } = collector('controllers', file);
  let doc: unknown;
  try {
    doc = parseYaml(text);
  } catch (error) {
    add('controllers.parse_error', `YAML could not be parsed: ${error instanceof Error ? error.message : String(error)}`);
    return { controllers: [], findings };
  }
  const root = asRecord(doc);
  if (!root) {
    add('controllers.parse_error', 'Controller YAML is not a mapping.');
    return { controllers: [], findings };
  }
  const knownJoints = new Set(urdfModels.flatMap((model) => model.joints.map((joint) => joint.name)));
  const limitBlocks = asRecord(root.joint_limits);
  if (limitBlocks) {
    for (const [jointName, rawLimits] of Object.entries(limitBlocks)) {
      const limits = asRecord(rawLimits);
      if (!limits) continue;
      if (urdfModels.length > 0 && !knownJoints.has(jointName)) {
        add('controllers.unknown_joint', `joint_limits names joint ${jointName}, which no URDF declares.`, jointName);
      }
      const unbounded = (kind: string, why: string): void => {
        add('controllers.unbounded_joint_limit', `joint_limits for ${jointName} ${why}.`, `${jointName}:${kind}`);
      };
      const bounded = (kind: string, flag: string, valueKey: string): void => {
        if (limits[flag] === false) unbounded(kind, `disables the ${kind} limit`);
        else if (limits[flag] === true) {
          const value = finite(limits[valueKey]);
          if (value === null || !(value > 0)) unbounded(kind, `sets ${flag} without a positive ${valueKey}`);
        }
      };
      bounded('velocity', 'has_velocity_limits', 'max_velocity');
      bounded('effort', 'has_effort_limits', 'max_effort');
      if (limits.has_acceleration_limits === true) {
        const maxAcceleration = finite(limits.max_acceleration);
        if (maxAcceleration === null || !(maxAcceleration > 0)) unbounded('acceleration', 'sets has_acceleration_limits without a positive max_acceleration');
      }
      if (limits.has_position_limits === true) {
        const lower = finite(limits.min_position);
        const upper = finite(limits.max_position);
        if (lower === null || upper === null || !(lower < upper)) unbounded('position', 'sets has_position_limits without min_position < max_position');
      }
      const flags = ['has_velocity_limits', 'has_effort_limits', 'has_position_limits', 'has_acceleration_limits'];
      if (flags.every((flag) => limits[flag] === undefined)) unbounded('none', 'declares no limit flags');
    }
  }
  const controllers: ControllerInfo[] = [];
  for (const [key, rawValue] of Object.entries(root)) {
    const params = asRecord(asRecord(rawValue)?.ros__parameters);
    if (!params) continue;
    const joints = asArray(params.joints ?? params.joint)
      .map((entry) => textOf(entry))
      .filter((joint) => joint.length > 0);
    if (joints.length === 0) continue;
    if (urdfModels.length === 0) add('controllers.no_urdf', `Controller ${key} lists joints but no URDF is in the target.`, key);
    else {
      for (const joint of joints) {
        if (!knownJoints.has(joint)) add('controllers.unknown_joint', `Controller ${key} names joint ${joint}, which no URDF declares.`, `${key}:${joint}`);
      }
    }
    controllers.push({ file, name: key, type: textOf(params.type) || 'unknown', joints });
  }
  return { controllers, findings };
}