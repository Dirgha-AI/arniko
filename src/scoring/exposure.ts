/**
 * Exposure from the deployment descriptors that exist in the repository.
 *
 * Exposure answers a different question from reachability: the code may be
 * reachable in principle, but is it deployed somewhere an attacker can talk to
 * it? Nothing in the repository states that directly, so this module reads the
 * descriptors that do — a compose file's published ports, a Kubernetes Service's
 * type, an Ingress's backends, a Dockerfile's EXPOSE — and reports the band each
 * one implies together with the file that said so.
 *
 * Two rules keep it honest:
 *
 * - Only a document produces a value. When a finding names a service that no
 *   descriptor mentions, or the repository has no descriptor at all, exposure is
 *   unknown (the 0.5 factor), never "internal" by default.
 * - `EXPOSE` is not a publish. A Dockerfile that exposes 8080 on a host that
 *   nothing routes to is internal, and the evidence says so.
 */

import { readdirSync, readFileSync, statSync } from 'fs';
import { join, basename } from 'path';
import { parseAllDocuments } from 'yaml';

export type ExposureBand = 'internet' | 'internal' | 'authenticated' | 'unexposed';

export interface DeploymentService {
  name: string;
  exposure: ExposureBand;
  /** The document and field that decided it. */
  evidence: string;
}

export interface DeploymentInventory {
  /** Descriptors that were read, relative to the target. */
  files: string[];
  /** Deployed services by lower-cased name. */
  services: Map<string, DeploymentService>;
}

/** The inventory in a shape a scan record can store and hand back. */
export interface StoredDeployment {
  files: string[];
  services: Array<[string, DeploymentService]>;
}

/** Records an inventory with the scan, so a later read scores what that scan saw. */
export function serializeDeployment(inventory: DeploymentInventory): StoredDeployment {
  return { files: [...inventory.files], services: [...inventory.services.entries()] };
}

/** Reads a stored inventory back, ignoring anything that is not its shape. */
export function deserializeDeployment(value: unknown): DeploymentInventory | undefined {
  if (!value || typeof value !== 'object') return undefined;
  const stored = value as Partial<StoredDeployment>;
  if (!Array.isArray(stored.services)) return undefined;

  const inventory: DeploymentInventory = {
    files: Array.isArray(stored.files) ? stored.files.filter((file): file is string => typeof file === 'string') : [],
    services: new Map(),
  };

  for (const entry of stored.services) {
    if (!Array.isArray(entry) || entry.length !== 2) continue;
    const [key, service] = entry as [unknown, unknown];
    if (typeof key !== 'string' || !service || typeof service !== 'object') continue;
    const { name, exposure, evidence } = service as Partial<DeploymentService>;
    if (typeof name !== 'string' || typeof exposure !== 'string' || typeof evidence !== 'string') continue;
    inventory.services.set(key, { name, exposure: exposure as ExposureBand, evidence });
  }

  return inventory;
}

/** Directories never worth reading for deployment descriptors. */
const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  '.pnpm-store',
  'vendor',
  'target',
  '.venv',
  'venv',
  '__pycache__',
]);

const MAX_DESCRIPTOR_BYTES = 256 * 1024;
const MAX_DEPTH = 4;

/** Walks the target and reads every deployment descriptor it finds. */
export function readDeploymentInventory(target: string): DeploymentInventory {
  const inventory: DeploymentInventory = { files: [], services: new Map() };

  const walk = (directory: string, depth: number): void => {
    let entries;
    try {
      entries = readdirSync(directory, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const path = join(directory, entry.name);

      if (entry.isDirectory()) {
        if (depth < MAX_DEPTH && !SKIP_DIRS.has(entry.name)) walk(path, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;

      const name = entry.name;
      const relative = path.slice(target.length + 1);
      if (isComposeFile(name)) {
        const text = readText(path);
        if (text && readCompose(text, relative, inventory)) inventory.files.push(relative);
        continue;
      }
      if (/^Dockerfile(\..*)?$/.test(name)) {
        const text = readText(path);
        if (text && readDockerfile(text, relative, inventory)) inventory.files.push(relative);
        continue;
      }
      if (/\.ya?ml$/.test(name)) {
        const text = readText(path);
        // Most YAML in a repository is not a manifest. A manifest names a `kind`
        // or a compose `services` block, so anything else is skipped unparsed.
        if (text && /^\s*(kind:|services:)/m.test(text) && readKubernetes(text, relative, inventory)) {
          inventory.files.push(relative);
        }
      }
    }
  };

  try {
    if (statSync(target).isDirectory()) walk(target, 0);
  } catch {
    return inventory;
  }

  return inventory;
}

/**
 * The exposure band a finding's service is deployed with, when a descriptor
 * names that service. `undefined` means nothing is known: the caller must not
 * turn that into "internal".
 */
export function exposureFor(
  inventory: DeploymentInventory | undefined,
  service: string | undefined
): { band: ExposureBand; evidence: string } | undefined {
  if (!inventory || !service) return undefined;
  const deployed = inventory.services.get(service.trim().toLowerCase());
  if (!deployed) return undefined;
  return { band: deployed.exposure, evidence: deployed.evidence };
}

/** Every service the inventory knows, for a caller that wants to name one. */
export function deployedServices(inventory: DeploymentInventory | undefined): string[] {
  return inventory ? [...inventory.services.keys()].sort() : [];
}

function isComposeFile(name: string): boolean {
  return /^(docker-)?compose[\w.-]*\.ya?ml$/.test(name);
}

function readText(path: string): string | null {
  try {
    if (statSync(path).size > MAX_DESCRIPTOR_BYTES) return null;
    return readFileSync(path, 'utf8');
  } catch {
    return null;
  }
}

function record(
  inventory: DeploymentInventory,
  name: unknown,
  exposure: ExposureBand,
  evidence: string
): void {
  if (typeof name !== 'string' || name.trim() === '') return;
  const key = name.trim().toLowerCase();
  const existing = inventory.services.get(key);
  // An upgrade is one-way: an Ingress discovered after the Service document
  // reclassifies the service as internet-facing, and a later ClusterIP document
  // does not undo it.
  if (existing && existing.exposure === 'internet') return;
  inventory.services.set(key, { name: name.trim(), exposure, evidence });
}

/** Reads a compose file. Returns whether it was a compose file at all. */
function readCompose(text: string, file: string, inventory: DeploymentInventory): boolean {
  const document = firstDocument(text);
  if (!document || typeof document !== 'object') return false;
  const services = (document as { services?: unknown }).services;
  if (!services || typeof services !== 'object') return false;

  for (const [name, definition] of Object.entries(services as Record<string, unknown>)) {
    if (!definition || typeof definition !== 'object') continue;
    const service = definition as { ports?: unknown[]; expose?: unknown[] };
    const ports = Array.isArray(service.ports) ? service.ports : [];

    if (ports.length === 0) {
      if (Array.isArray(service.expose) && service.expose.length > 0) {
        record(inventory, name, 'internal', `${file}: service "${name}" exposes ${service.expose.join(', ')} without publishing a host port`);
      }
      continue;
    }

    const published = ports.map<string>((port) => (typeof port === 'object' && port ? String((port as { published?: unknown }).published ?? '') : String(port)));
    const loopbackOnly = ports.every((port) => {
      const host = typeof port === 'object' && port ? String((port as { host_ip?: unknown }).host_ip ?? '') : String(port);
      return host.startsWith('127.') || host === '::1';
    });

    record(
      inventory,
      name,
      loopbackOnly ? 'internal' : 'internet',
      loopbackOnly
        ? `${file}: service "${name}" publishes ${published.join(', ')} on loopback only`
        : `${file}: service "${name}" publishes host ports ${published.join(', ')}`
    );
  }

  return true;
}

/** Reads a Dockerfile's EXPOSE lines. Returns whether it declared any. */
function readDockerfile(text: string, file: string, inventory: DeploymentInventory): boolean {
  const exposed = text
    .split('\n')
    .filter((line) => /^\s*EXPOSE\s+/i.test(line))
    .flatMap((line) => line.replace(/^\s*EXPOSE\s+/i, '').trim().split(/\s+/));

  if (exposed.length === 0) return false;
  // A Dockerfile names no service, and EXPOSE publishes nothing: record the
  // container as internally reachable under the image's own directory name so a
  // finding can name it, but never as internet-facing.
  const name = basename(file) === 'Dockerfile' ? basename(join(file, '..')) || file : file;
  record(
    inventory,
    name,
    'internal',
    `${file}: EXPOSE ${exposed.join(', ')}; no descriptor in this repository publishes a host port`
  );
  return true;
}

/** Reads Kubernetes documents. Returns whether any of them was one. */
function readKubernetes(text: string, file: string, inventory: DeploymentInventory): boolean {
  let recognised = false;
  let documents;
  try {
    documents = parseAllDocuments(text);
  } catch {
    return false;
  }

  for (const parsed of documents) {
    const document = toMapping(parsed);
    if (!document) continue;
    const kind = String(document['kind'] ?? '');

    if (kind === 'Service') {
      recognised = true;
      const name = (document['metadata'] as { name?: unknown } | undefined)?.name;
      const type = String((document['spec'] as { type?: unknown } | undefined)?.type ?? 'ClusterIP');
      const exposure: ExposureBand = type === 'LoadBalancer' || type === 'NodePort' ? 'internet' : 'internal';
      record(inventory, name, exposure, `${file}: Service "${String(name)}" is type ${type}`);
      continue;
    }

    if (kind === 'Ingress') {
      recognised = true;
      const spec = document['spec'] as Record<string, unknown> | undefined;
      const backends = ingressBackends(spec);
      for (const backend of backends) {
        record(inventory, backend, 'internet', `${file}: Ingress routes to service "${backend}"`);
      }
      continue;
    }

    if (kind === 'Deployment' || kind === 'StatefulSet' || kind === 'DaemonSet') {
      recognised = true;
      const name = (document['metadata'] as { name?: unknown } | undefined)?.name;
      // A workload alone does not say anything about exposure; it registers the
      // name so an Ingress or Service found in another document can point at it.
      if (typeof name === 'string' && !inventory.services.has(name.toLowerCase())) {
        inventory.services.set(name.toLowerCase(), {
          name,
          exposure: 'internal',
          evidence: `${file}: ${kind} "${name}" has no internet-facing Service or Ingress in this repository`,
        });
      }
    }
  }

  return recognised;
}

function ingressBackends(spec: Record<string, unknown> | undefined): string[] {
  if (!spec) return [];
  const names = new Set<string>();

  const rules = Array.isArray(spec['rules']) ? spec['rules'] : [];
  for (const rule of rules) {
    const paths = (rule as { http?: { paths?: unknown[] } })?.http?.paths;
    if (!Array.isArray(paths)) continue;
    for (const path of paths) {
      const name = serviceNameFromBackend((path as { backend?: unknown })?.backend);
      if (name) names.add(name);
    }
  }

  const defaultName = serviceNameFromBackend(spec['defaultBackend']);
  if (defaultName) names.add(defaultName);

  return [...names];
}

function serviceNameFromBackend(backend: unknown): string | undefined {
  if (!backend || typeof backend !== 'object') return undefined;
  const name = (backend as { service?: { name?: unknown }; serviceName?: unknown }).service?.name;
  if (typeof name === 'string') return name;
  const legacy = (backend as { serviceName?: unknown }).serviceName;
  return typeof legacy === 'string' ? legacy : undefined;
}

/**
 * A parsed YAML document as a mapping, or undefined when it is not one.
 *
 * `parseAllDocuments` collects a document's errors instead of throwing, and a
 * document that did not parse cleanly can still throw from `toJS()`. A single
 * unreadable document must not take the whole descriptor read down with it, so
 * each document is converted behind its own guard.
 */
function toMapping(document: { toJS?: () => unknown } | undefined): Record<string, unknown> | undefined {
  if (!document || typeof document.toJS !== 'function') return undefined;
  try {
    const value = document.toJS();
    return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function firstDocument(text: string): Record<string, unknown> | undefined {
  try {
    return toMapping(parseAllDocuments(text)[0]);
  } catch {
    return undefined;
  }
}
