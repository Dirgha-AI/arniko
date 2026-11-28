/**
 * docker-compose files to reachability.
 *
 * A compose service is reachable from outside the host only through a published
 * port. The rule this module applies, and the field it rests on:
 *
 * - `ports` publishes a container port on the host. Without a `host_ip` the
 *   binding is on every interface (`0.0.0.0`), so the service is internet-facing;
 *   with a loopback `host_ip` it is not reachable from off the host.
 * - A bare container port (`- "3000"`) asks Docker for a random host port on
 *   every interface, which is the same exposure as an explicit binding.
 * - `expose` and another service on the same network give cluster-level reach
 *   only: compose networking never forwards a port the file does not publish.
 * - `network_mode: host` puts the container straight on the host's interfaces.
 *
 * Privilege is read from `privileged`, `cap_add`, `user`, the host namespaces,
 * mounted host paths and the credentials written into `environment`.
 */

import type {
  AnalysedFile,
  AuthEvidence,
  ContextRisk,
  Evidence,
  ExposurePath,
  Reachability,
  ServiceRecord,
  SkippedFile,
} from './types.js';
import { render, YamlSource } from './yaml.js';

const COMPOSE_FILE = /^(docker-)?compose(\.[\w.-]+)?\.ya?ml$/i;

const CREDENTIAL_KEY =
  /(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|credential|(^|_)auth(_|$))/i;

const SENSITIVE_HOST_PATHS = ['/etc', '/var/run', '/proc', '/sys', '/root', '/home', '/boot', '/var/lib/docker'];

const DOCKER_SOCKET = '/var/run/docker.sock';

export interface ComposeParseResult {
  records: ServiceRecord[];
  analysed: AnalysedFile[];
  skipped: SkippedFile[];
  warnings: string[];
  /** Compose file and the build contexts it declares, for linking Dockerfiles to services. */
  builds: Array<{ serviceId: string; context: string; dockerfile: string | null }>;
}

export function isComposeFile(path: string): boolean {
  const name = path.split('/').pop() ?? path;
  return COMPOSE_FILE.test(name);
}

export function parseCompose(files: Array<{ manifest: string; text: string }>): ComposeParseResult {
  const records: ServiceRecord[] = [];
  const analysed: AnalysedFile[] = [];
  const skipped: SkippedFile[] = [];
  const warnings: string[] = [];
  const builds: ComposeParseResult['builds'] = [];

  for (const file of files) {
    const source = new YamlSource(file.manifest, file.text);
    if (source.error) {
      skipped.push({ manifest: file.manifest, reason: `not valid YAML: ${source.error}` });
      continue;
    }
    const doc = source.documents[0];
    if (!doc) {
      skipped.push({ manifest: file.manifest, reason: 'the file is empty' });
      continue;
    }
    const syntax = source.errors(doc);
    if (syntax.length > 0) {
      skipped.push({ manifest: file.manifest, reason: `YAML syntax error: ${syntax[0]}` });
      continue;
    }

    const services = source.entries(doc, ['services']);
    if (services.length === 0) {
      skipped.push({ manifest: file.manifest, reason: 'no `services` mapping, so it is not a compose file this analysis understands' });
      continue;
    }
    analysed.push({ manifest: file.manifest, kind: 'compose' });

    const directory = file.manifest.includes('/') ? file.manifest.slice(0, file.manifest.lastIndexOf('/')) : '.';
    const idPrefix = directory === '.' ? '' : `${directory}/`;

    for (const entry of services) {
      const base = ['services', entry.key];
      const id = `${idPrefix}${entry.key}`;
      const image = source.string(doc, [...base, 'image']);
      const images = image ? [String(image.value)] : [];

      const paths: ExposurePath[] = [];
      const risks: ContextRisk[] = [];
      const auth: AuthEvidence[] = [];

      const networkMode = source.string(doc, [...base, 'network_mode']);
      const mode = String(networkMode?.value ?? '');

      const portCount = source.length(doc, [...base, 'ports']);
      const bindings: Binding[] = [];
      for (let index = 0; index < portCount; index += 1) {
        const raw = source.at(doc, [...base, 'ports', index]);
        if (!raw) continue;
        const binding = readBinding(raw.value, raw.line);
        if (!binding) {
          warnings.push(`${file.manifest}: ports[${index}] of service "${entry.key}" was not understood: ${render(raw.value)}`);
          continue;
        }
        bindings.push(binding);
      }

      if (mode === 'host') {
        paths.push({
          to: 'internet',
          summary: `Service "${entry.key}" runs with network_mode: host.`,
          evidence: [
            {
              manifest: file.manifest,
              line: networkMode?.line ?? entry.line,
              field: `${base.join('.')}.network_mode`,
              value: mode,
              note: 'The container has no network namespace of its own, so anything it listens on is reachable on the host’s interfaces.',
              basis: 'direct',
            },
          ],
        });
        risks.push({
          kind: 'host-network',
          class: 'privilege',
          severity: 'medium',
          evidence: {
            manifest: file.manifest,
            line: networkMode?.line ?? entry.line,
            field: `${base.join('.')}.network_mode`,
            value: mode,
            note: 'With the host network the container can reach and be reached by every service bound on the host, including ones bound to loopback.',
            basis: 'direct',
          },
        });
      }

      for (const binding of bindings) {
        if (binding.loopback) {
          const existing = paths.find((path) => path.to === 'cluster');
          const evidence: Evidence = {
            manifest: file.manifest,
            line: binding.line,
            field: `${base.join('.')}.ports`,
            value: binding.raw,
            note: 'The host side of this binding is a loopback address, so the port is not reachable from off the host.',
            basis: 'direct',
          };
          if (existing) existing.evidence.push(evidence);
          else
            paths.push({
              to: 'cluster',
              summary: `Service "${entry.key}" publishes ${binding.raw} on loopback only.`,
              evidence: [evidence],
            });
          continue;
        }
        paths.push({
          to: 'internet',
          summary: `Service "${entry.key}" publishes ${binding.raw} on every host interface.`,
          evidence: [
            {
              manifest: file.manifest,
              line: binding.line,
              field: `${base.join('.')}.ports`,
              value: binding.raw,
              note:
                binding.published === null
                  ? 'Docker picks a random host port for this container port and binds it on 0.0.0.0, so the service is reachable wherever the host is.'
                  : 'The binding has no loopback host IP, so Docker binds it on 0.0.0.0 and the service is reachable wherever the host is.',
              basis: 'direct',
            },
          ],
        });
      }

      if (paths.length === 0) {
        if (mode === 'none') {
          warnings.push(
            `${file.manifest}: service "${entry.key}" sets network_mode: none, so no route reaches it and it is scored as deployed but unreachable.`
          );
        } else {
          const networks = source.entries(doc, [...base, 'networks']);
          paths.push({
            to: 'cluster',
            summary:
              networks.length > 0
                ? `Service "${entry.key}" is attached to ${networks.map((network) => network.key).join(', ')} and publishes no port.`
                : `Service "${entry.key}" publishes no port and is reachable only from the compose network.`,
            evidence: [
              {
                manifest: file.manifest,
                line: entry.line,
                field: `${base.join('.')}.ports`,
                value: 'absent',
                note: 'No `ports` entry publishes a container port on the host, so only containers on the compose network can reach it.',
                basis: 'direct',
              },
            ],
          });
        }
      }

      risks.push(...serviceRisks(source, file.manifest, doc, base, entry.key));

      const volumeCount = source.length(doc, [...base, 'volumes']);
      for (let index = 0; index < volumeCount; index += 1) {
        const volume = source.at(doc, [...base, 'volumes', index]);
        if (volume) risks.push(...volumeRisks(file.manifest, volume, `${base.join('.')}.volumes[${index}]`));
      }

      const build = source.at(doc, [...base, 'build']);
      if (build) {
        const context =
          typeof build.value === 'string'
            ? build.value
            : typeof build.value === 'object' && build.value !== null
              ? String((build.value as Record<string, unknown>)['context'] ?? '.')
              : '.';
        const dockerfileValue =
          typeof build.value === 'object' && build.value !== null
            ? (build.value as Record<string, unknown>)['dockerfile']
            : null;
        const contextPath = resolveComposePath(directory, context);
        builds.push({
          serviceId: id,
          context: contextPath,
          // compose resolves `dockerfile` inside the build context, not beside
          // the compose file.
          dockerfile: typeof dockerfileValue === 'string' ? resolveComposePath(contextPath, dockerfileValue) : null,
        });
      }

      records.push({
        id,
        source: 'compose',
        name: entry.key,
        workloadKind: 'compose service',
        images,
        ports: bindings
          .map((binding) => Number(binding.target))
          .filter((port) => Number.isFinite(port) && port > 0),
        reachability: strongest(paths),
        paths,
        risks,
        auth,
        mesh: [],
      });
    }
  }

  return { records, analysed, skipped, warnings, builds };
}

interface Binding {
  raw: string;
  /** Container port, when the entry names one. */
  target: string | null;
  published: string | null;
  hostIp: string | null;
  loopback: boolean;
  line: number;
}

function readBinding(value: unknown, line: number): Binding | null {
  if (typeof value === 'number') {
    return { raw: String(value), target: String(value), published: null, hostIp: null, loopback: false, line };
  }
  if (typeof value === 'string') {
    const parts = splitBinding(value);
    const raw = value.trim();
    if (parts.length === 1) {
      return { raw, target: parts[0] ?? null, published: null, hostIp: null, loopback: false, line };
    }
    if (parts.length === 2) {
      const [published, target] = parts;
      if (!published || !target) return null;
      return { raw, target, published, hostIp: null, loopback: false, line };
    }
    const hostIp = parts[0] ?? null;
    const published = parts[1] ?? null;
    const target = parts[2] ?? null;
    return { raw, target, published, hostIp, loopback: isLoopback(hostIp), line };
  }
  if (typeof value === 'object' && value !== null) {
    const entry = value as Record<string, unknown>;
    const published = entry['published'] === undefined ? null : String(entry['published']);
    const hostIp = entry['host_ip'] === undefined ? null : String(entry['host_ip']);
    return {
      raw: `${hostIp ? `${hostIp}:` : ''}${published ?? ''}:${String(entry['target'] ?? '')}`,
      target: entry['target'] === undefined ? null : String(entry['target']),
      published,
      hostIp,
      loopback: isLoopback(hostIp),
      line,
    };
  }
  return null;
}

function splitBinding(text: string): string[] {
  const trimmed = text.trim();
  const bracketed = /^\[([^\]]+)\]:(.*)$/.exec(trimmed);
  if (bracketed) return [bracketed[1] as string, ...(bracketed[2] as string).split(':')];
  return trimmed.split(':');
}

function isLoopback(hostIp: string | null): boolean {
  if (!hostIp) return false;
  return hostIp === 'localhost' || hostIp === '::1' || hostIp.startsWith('127.');
}

function serviceRisks(
  source: YamlSource,
  manifest: string,
  doc: Parameters<YamlSource['at']>[0],
  base: string[],
  name: string
): ContextRisk[] {
  const risks: ContextRisk[] = [];
  const at = (field: string) => source.at(doc, [...base, field]);

  const privileged = at('privileged');
  if (privileged?.value === true) {
    risks.push({
      kind: 'privileged',
      class: 'privilege',
      severity: 'high',
      evidence: {
        manifest,
        line: privileged.line,
        field: `${base.join('.')}.privileged`,
        value: 'true',
        note: `Service "${name}" runs privileged: it has every capability and access to the host's devices.`,
        basis: 'direct',
      },
    });
  }

  const capabilities = at('cap_add');
  if (Array.isArray(capabilities?.value) && capabilities.value.length > 0) {
    const dangerous = capabilities.value.some((capability) =>
      /^(ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH)$/i.test(String(capability))
    );
    risks.push({
      kind: 'capability-added',
      class: 'privilege',
      severity: dangerous ? 'high' : 'medium',
      evidence: {
        manifest,
        line: capabilities.line,
        field: `${base.join('.')}.cap_add`,
        value: render(capabilities.value),
        note: `Service "${name}" adds capabilities beyond the default set.`,
        basis: 'direct',
      },
    });
  }

  const user = at('user');
  if (user && (String(user.value) === '0' || /^root$/i.test(String(user.value).split(':')[0] ?? ''))) {
    risks.push({
      kind: 'root-user',
      class: 'privilege',
      severity: 'medium',
      evidence: {
        manifest,
        line: user.line,
        field: `${base.join('.')}.user`,
        value: String(user.value),
        note: `Service "${name}" runs as root.`,
        basis: 'direct',
      },
    });
  }

  for (const [field, kind] of [
    ['pid', 'host-pid'],
    ['ipc', 'host-ipc'],
  ] as const) {
    const value = at(field);
    if (String(value?.value ?? '') !== 'host') continue;
    risks.push({
      kind,
      class: 'privilege',
      severity: 'high',
      evidence: {
        manifest,
        line: value?.line ?? 1,
        field: `${base.join('.')}.${field}`,
        value: 'host',
        note:
          kind === 'host-pid'
            ? `Service "${name}" shares the host PID namespace, so it can see and signal host processes.`
            : `Service "${name}" shares the host IPC namespace.`,
        basis: 'direct',
      },
    });
  }

  const environment = at('environment');
  if (environment) {
    for (const [key, value, line] of environmentEntries(source, doc, base)) {
      if (!CREDENTIAL_KEY.test(key)) continue;
      const interpolated = value.startsWith('${');
      risks.push({
        kind: 'credential-in-manifest',
        class: 'secret',
        severity: interpolated ? 'low' : 'high',
        evidence: {
          manifest,
          line,
          field: `${base.join('.')}.environment.${key}`,
          value: `<redacted, ${value.length} characters>`,
          note: interpolated
            ? 'The credential is substituted at deploy time, and any default written after the placeholder is redacted here because it is a working credential.'
            : 'A credential is written into the compose file, so it is in version control and in every copy of it.',
          basis: 'direct',
        },
      });
    }
  }

  const envFiles = at('env_file');
  if (envFiles) {
    risks.push({
      kind: 'secret-in-env',
      class: 'secret',
      severity: 'low',
      evidence: {
        manifest,
        line: envFiles.line,
        field: `${base.join('.')}.env_file`,
        value: render(envFiles.value),
        note: `Service "${name}" takes environment variables from a file outside this analysis, so what it receives cannot be read here.`,
        basis: 'direct',
      },
    });
  }

  return risks;
}

function environmentEntries(
  source: YamlSource,
  doc: Parameters<YamlSource['at']>[0],
  base: string[]
): Array<[string, string, number]> {
  const out: Array<[string, string, number]> = [];
  const count = source.length(doc, [...base, 'environment']);
  for (let index = 0; index < count; index += 1) {
    const item = source.at(doc, [...base, 'environment', index]);
    if (typeof item?.value !== 'string') continue;
    const separator = item.value.indexOf('=');
    if (separator <= 0) continue;
    out.push([item.value.slice(0, separator), item.value.slice(separator + 1), item.line]);
  }
  if (out.length > 0) return out;
  for (const entry of source.entries(doc, [...base, 'environment'])) {
    out.push([entry.key, entry.value === null ? '' : render(entry.value), entry.line]);
  }
  return out;
}

function volumeRisks(manifest: string, volume: Located, field: string): ContextRisk[] {
  const risks: ContextRisk[] = [];
  let sourcePath: string | null = null;
  let volumeType: string | null = null;
  if (typeof volume.value === 'string') {
    const separator = volume.value.indexOf(':');
    sourcePath = separator > 0 ? volume.value.slice(0, separator) : null;
  } else if (typeof volume.value === 'object' && volume.value !== null) {
    const entry = volume.value as Record<string, unknown>;
    sourcePath = entry['source'] === undefined ? null : String(entry['source']);
    volumeType = entry['type'] === undefined ? null : String(entry['type']);
  }
  if (!sourcePath || !sourcePath.startsWith('/')) return risks;
  if (volumeType === 'tmpfs') return risks;

  if (sourcePath === DOCKER_SOCKET) {
    risks.push({
      kind: 'docker-socket-mounted',
      class: 'privilege',
      severity: 'high',
      evidence: {
        manifest,
        line: volume.line,
        field,
        value: render(volume.value),
        note: 'The Docker socket is mounted into the container, which lets it start containers on the host as root.',
        basis: 'direct',
      },
    });
    return risks;
  }

  const sensitive = SENSITIVE_HOST_PATHS.some((prefix) => sourcePath === prefix || sourcePath.startsWith(`${prefix}/`));
  risks.push({
    kind: 'host-path-mounted',
    class: 'privilege',
    severity: sensitive ? 'high' : 'medium',
    evidence: {
      manifest,
      line: volume.line,
      field,
      value: sourcePath,
      note: `A host path is bind-mounted into the container, so changes inside it write to the host filesystem.`,
      basis: 'direct',
    },
  });
  return risks;
}

function resolveComposePath(directory: string, value: string): string {
  const parts = `${directory === '.' ? '' : `${directory}/`}${value}`.split('/');
  const stack: string[] = [];
  for (const part of parts) {
    if (part === '' || part === '.') continue;
    if (part === '..') stack.pop();
    else stack.push(part);
  }
  return stack.join('/');
}

function strongest(paths: ExposurePath[]): Reachability {
  if (paths.some((path) => path.to === 'internet')) return 'internet';
  if (paths.some((path) => path.to === 'cluster')) return 'cluster';
  return 'none';
}

type Located = { value: unknown; line: number };
