/**
 * Dependency and WASM checks for the robotics supply-chain gate: exact pins
 * for LeRobot/PyTorch and robotics JS packages, a lockfile beside package.json,
 * no trust_remote_code, and WASM header/section validation with a SHA-256
 * inventory.
 */

import { parse as parseToml } from 'smol-toml';
import { finding, type RoboticsFinding } from './checks.js';

type Dict = Record<string, unknown>;
function asRecord(value: unknown): Dict | null { return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Dict) : null; }
function asArray(value: unknown): unknown[] { return value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]; }
function collector(family: 'js_deps' | 'python_deps' | 'wasm', file: string): { findings: RoboticsFinding[]; add: (code: string, message: string, detail?: string) => void } {
  const findings: RoboticsFinding[] = [];
  return { findings, add: (code, message, detail) => findings.push(finding(family, code, message, file, detail)) };
}

export const ROBOTICS_PY_PACKAGES: ReadonlySet<string> = new Set(['lerobot', 'torch', 'transformers', 'safetensors', 'huggingface-hub', 'accelerate', 'mujoco']);
function normalizePyName(raw: string): string { return raw.trim().toLowerCase().replace(/[_.]+/g, '-'); }
function isExactPipPin(spec: string): boolean { return /^===?[A-Za-z0-9][A-Za-z0-9.+!\-]*$/.test(spec.trim()); }
const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;

function checkRequirementText(raw: string, add: (code: string, message: string, detail?: string) => void): { checked: number; pinned: string[] } {
  const line = raw.replace(/\s+#.*$/, '').replace(/^#.*$/, '').trim();
  if (line.length === 0 || line.startsWith('-')) return { checked: 0, pinned: [] };
  const requirement = line.split(';')[0]?.trim() ?? '';
  const match = /^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(.*)$/.exec(requirement);
  if (!match) return { checked: 0, pinned: [] };
  const name = normalizePyName(match[1] ?? '');
  if (!ROBOTICS_PY_PACKAGES.has(name)) return { checked: 0, pinned: [] };
  const spec = (match[2] ?? '').trim();
  if (isExactPipPin(spec)) return { checked: 1, pinned: [`${name}${spec}`] };
  add('pydeps.unpinned_dependency', `${name} is not pinned to an exact version (${spec || 'no version specifier'}).`, `${name}:${spec || 'unpinned'}`);
  return { checked: 1, pinned: [] };
}

export function checkRequirements(text: string, file: string): { findings: RoboticsFinding[]; checked: number; pinned: string[] } {
  const { findings, add } = collector('python_deps', file);
  const pinned: string[] = [];
  let checked = 0;
  for (const raw of text.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
    const result = checkRequirementText(raw, add);
    checked += result.checked;
    pinned.push(...result.pinned);
  }
  return { findings, checked, pinned };
}

export function checkPyproject(text: string, file: string): { findings: RoboticsFinding[]; checked: number; pinned: string[] } {
  const { findings, add } = collector('python_deps', file);
  const pinned: string[] = [];
  let checked = 0;
  let doc: unknown;
  try { doc = parseToml(text); } catch (error) {
    add('pydeps.parse_error', `pyproject.toml could not be parsed: ${error instanceof Error ? error.message : String(error)}`);
    return { findings, checked, pinned };
  }
  const root = asRecord(doc) ?? {};
  const project = asRecord(root.project);
  const requirements: string[] = [];
  for (const dep of asArray(project?.dependencies)) if (typeof dep === 'string') requirements.push(dep);
  const optional = asRecord(project?.['optional-dependencies']);
  if (optional) for (const group of Object.values(optional)) for (const dep of asArray(group)) if (typeof dep === 'string') requirements.push(dep);
  for (const requirement of requirements) {
    const result = checkRequirementText(requirement, add);
    checked += result.checked;
    pinned.push(...result.pinned);
  }
  const poetry = asRecord(asRecord(asRecord(root.tool)?.poetry)?.dependencies);
  if (poetry) {
    for (const [rawName, rawSpec] of Object.entries(poetry)) {
      const name = normalizePyName(rawName);
      if (name === 'python' || !ROBOTICS_PY_PACKAGES.has(name)) continue;
      checked += 1;
      let spec = typeof rawSpec === 'string' ? rawSpec.trim() : '';
      const record = asRecord(rawSpec);
      if (record && typeof record.version === 'string') spec = record.version.trim();
      if (/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(spec)) pinned.push(`${name}==${spec}`);
      else add('pydeps.unpinned_dependency', `${name} is not pinned to an exact version (${spec || 'no version specifier'}).`, `${name}:${spec || 'unpinned'}`);
    }
  }
  return { findings, checked, pinned };
}

export function checkPythonSource(text: string, file: string): { findings: RoboticsFinding[]; checked: number } {
  const { findings, add } = collector('python_deps', file);
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    if (/\btrust_remote_code\s*=\s*True\b/.test(line)) add('pydeps.trust_remote_code', 'trust_remote_code=True executes code shipped in the checkpoint repository.', `line ${index + 1}`);
  }
  return { findings, checked: 1 };
}

export const ROBOTICS_JS_PACKAGES: ReadonlySet<string> = new Set(['@mujoco/mujoco', 'three', '@dimforge/rapier3d', '@dimforge/rapier3d-compat', 'urdf-loader', 'roslib', '@foxglove/rosmsg']);

export function checkPackageJson(text: string, file: string, lockfiles: readonly string[]): { findings: RoboticsFinding[]; checked: number; pinned: string[] } {
  const { findings, add } = collector('js_deps', file);
  const pinned: string[] = [];
  let checked = 0;
  let doc: unknown;
  try { doc = JSON.parse(text) as unknown; } catch (error) {
    add('js.parse_error', `package.json could not be parsed: ${error instanceof Error ? error.message : String(error)}`);
    return { findings, checked, pinned };
  }
  const root = asRecord(doc) ?? {};
  const deps: Dict = {};
  for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const block = asRecord(root[key]);
    if (block) Object.assign(deps, block);
  }
  for (const [name, rawSpec] of Object.entries(deps)) {
    if (!ROBOTICS_JS_PACKAGES.has(name)) continue;
    checked += 1;
    const spec = typeof rawSpec === 'string' ? rawSpec.trim() : '';
    if (EXACT_SEMVER.test(spec)) pinned.push(`${name}@${spec}`);
    else add('js.unpinned_dependency', `${name} is declared as ${spec || 'an empty range'} rather than an exact version.`, `${name}:${spec || 'unpinned'}`);
  }
  if (Object.keys(deps).length > 0 && lockfiles.length === 0) {
    add('js.lockfile_missing', 'package.json declares dependencies but no lockfile sits beside it.');
  }
  return { findings, checked, pinned };
}

export interface WasmInfo { file: string; bytes: number; sha256: string }

export function checkWasm(bytes: Buffer, file: string, sha256: string): { info: WasmInfo; findings: RoboticsFinding[] } {
  const { findings, add } = collector('wasm', file);
  const headerOk = bytes.length >= 8 && bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d && bytes.readUInt32LE(4) === 1;
  if (!headerOk) add('wasm.invalid_header', 'File does not start with the WASM magic and version 1.', `${bytes.length} bytes`);
  else {
    let offset = 8;
    while (offset < bytes.length) {
      const sectionId = bytes[offset] ?? 0;
      offset += 1;
      let size = 0;
      let shift = 0;
      let terminated = false;
      while (offset < bytes.length && shift <= 28) {
        const byte = bytes[offset] ?? 0;
        offset += 1;
        size += (byte & 0x7f) * 2 ** shift;
        shift += 7;
        if ((byte & 0x80) === 0) { terminated = true; break; }
      }
      if (!terminated || sectionId > 13 || offset + size > bytes.length) {
        add('wasm.invalid_section', `WASM section ${sectionId} is malformed or overruns the file.`, `offset:${offset}`);
        break;
      }
      offset += size;
    }
  }
  return { info: { file, bytes: bytes.length, sha256 }, findings };
}
