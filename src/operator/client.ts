/**
 * The Kubernetes API surface the operator needs, and nothing more.
 *
 * Two decisions worth stating.
 *
 * **No client library.** The operator lists one resource and patches its status.
 * A dependency for that is a dependency to patch, and this program ships to
 * air-gapped clusters where an unpatched transitive dependency is a finding
 * against Arniko itself.
 *
 * **Every failure is an exception.** A non-2xx answer, a body that is not the
 * object it claims to be, and a socket that never answers all throw. The caller
 * logs the failure and changes nothing, so a cluster whose API is unreachable
 * keeps the status it last recorded rather than being handed a fresh "Pending".
 */

import { readFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { API_GROUP, API_VERSION, SCAN_PLURAL, type ArnikoScanResource, type ArnikoScanStatus } from './crd.js';

export interface KubernetesConfig {
  /** Scheme and host:port, for example https://10.96.0.1:443 */
  apiUrl: string;
  token: string;
  /** PEM contents, not a path. Resolved once by `configFromEnvironment`. */
  ca?: string;
  /** False only for a test server. Never inferred from anything. */
  verifyTls: boolean;
}

export class KubernetesApiError extends Error {
  constructor(
    message: string,
    readonly status: number | null,
    readonly body: string
  ) {
    super(message);
    this.name = 'KubernetesApiError';
  }
}

export interface KubernetesClient {
  listScans(namespace: string): Promise<ArnikoScanResource[]>;
  patchStatus(namespace: string, name: string, status: ArnikoScanStatus): Promise<void>;
  /** Proves the credential, the CA and the permission before anything is claimed. */
  whoAmI(namespace: string): Promise<string>;
}

export interface ApiResponse {
  status: number;
  body: string;
}

function send(config: KubernetesConfig, method: string, path: string, body?: string, contentType?: string): Promise<ApiResponse> {
  return new Promise((resolve, reject) => {
    const url = new URL(path, config.apiUrl);
    const request = httpsRequest(
      url,
      {
        method,
        headers: {
          authorization: `Bearer ${config.token}`,
          accept: 'application/json',
          ...(contentType ? { 'content-type': contentType } : {}),
          ...(body ? { 'content-length': Buffer.byteLength(body) } : {}),
        },
        ...(config.ca ? { ca: config.ca } : {}),
        rejectUnauthorized: config.verifyTls,
        timeout: 15_000,
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('end', () =>
          resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
        );
      }
    );
    request.on('timeout', () =>
      request.destroy(new Error(`the Kubernetes API did not answer within 15s: ${method} ${path}`))
    );
    request.on('error', (error) => reject(new Error(describeTransportFailure(config, method, path, error))));
    if (body) request.write(body);
    request.end();
  });
}

/**
 * A socket-level failure, said in full. `fetch failed` alone sends whoever reads
 * the log looking in the wrong place; the address and the method are the two
 * facts that separate a wrong URL from a firewall.
 */
export function describeTransportFailure(
  config: KubernetesConfig,
  method: string,
  path: string,
  error: unknown
): string {
  const address = new URL(path, config.apiUrl).origin;
  const detail = error instanceof Error ? error.message : String(error);
  return `the Kubernetes API at ${address} did not answer ${method} ${path}: ${detail}`;
}

function describeFailure(method: string, path: string, response: ApiResponse): KubernetesApiError {
  const detail = response.body.length > 400 ? `${response.body.slice(0, 400)}…` : response.body;
  return new KubernetesApiError(
    `the Kubernetes API answered ${response.status} to ${method} ${path}: ${detail || '(no body)'}`,
    response.status,
    response.body
  );
}

/**
 * The service account, read from the mount the kubelet provides.
 *
 * A missing token file is not defaulted to an empty string: an operator that
 * asks the API anonymously gets 403 on every call and would look like a
 * permissions problem rather than a broken deployment.
 */
export function configFromEnvironment(env: NodeJS.ProcessEnv = process.env): KubernetesConfig {
  const explicit = env.ARNIKO_KUBERNETES_API_URL;
  const host = env.KUBERNETES_SERVICE_HOST;
  const port = env.KUBERNETES_SERVICE_PORT ?? '443';
  const apiUrl = explicit ?? (host ? `https://${host}:${port}` : null);
  if (!apiUrl) {
    throw new Error(
      'no Kubernetes API address: set ARNIKO_KUBERNETES_API_URL, or run in a cluster where KUBERNETES_SERVICE_HOST is set'
    );
  }

  const tokenPath = env.ARNIKO_KUBERNETES_TOKEN_FILE ?? '/var/run/secrets/kubernetes.io/serviceaccount/token';
  let token = env.ARNIKO_KUBERNETES_TOKEN ?? '';
  let tokenSource = 'ARNIKO_KUBERNETES_TOKEN';
  if (!token) {
    try {
      token = readFileSync(tokenPath, 'utf8').trim();
      tokenSource = tokenPath;
    } catch {
      throw new Error(`no service account token: set ARNIKO_KUBERNETES_TOKEN or mount ${tokenPath}`);
    }
  }
  if (!token) throw new Error(`the token from ${tokenSource} is empty, so every call would be anonymous`);

  const caPath = env.ARNIKO_KUBERNETES_CA_FILE ?? '/var/run/secrets/kubernetes.io/serviceaccount/ca.crt';
  let ca: string | undefined;
  try {
    ca = readFileSync(caPath, 'utf8');
  } catch {
    if (env.ARNIKO_KUBERNETES_CA === 'insecure') {
      // Only ever from a name that has to be typed out. A silently skipped
      // verification is a man in the middle with a matching status code.
      return { apiUrl, token, verifyTls: false };
    }
    throw new Error(
      `no cluster CA: mount ${caPath}, or set ARNIKO_KUBERNETES_CA=insecure to talk to a server with no valid certificate`
    );
  }

  return { apiUrl, token, ca, verifyTls: true };
}

/**
 * How a request reaches the API. Injected so the client's semantics — the paths
 * it builds, the patch it sends, and which answers it refuses — can be tested
 * without a cluster and without a certificate.
 */
export type Transport = (
  config: KubernetesConfig,
  method: string,
  path: string,
  body?: string,
  contentType?: string
) => Promise<ApiResponse>;

export function createClient(config: KubernetesConfig, transport: Transport = send): KubernetesClient {
  const base = `/apis/${API_GROUP}/${API_VERSION}`;

  const parseObject = <T>(method: string, path: string, response: ApiResponse): T => {
    if (response.status < 200 || response.status >= 300) throw describeFailure(method, path, response);
    try {
      return JSON.parse(response.body) as T;
    } catch {
      throw new KubernetesApiError(
        `the Kubernetes API answered 2xx to ${method} ${path} with a body that is not JSON: ${response.body.slice(0, 200)}`,
        response.status,
        response.body
      );
    }
  };

  return {
    async listScans(namespace: string): Promise<ArnikoScanResource[]> {
      const path = `${base}/namespaces/${encodeURIComponent(namespace)}/${SCAN_PLURAL}`;
      const response = await transport(config, 'GET', path);
      const list = parseObject<{ items?: ArnikoScanResource[] }>('GET', path, response);
      if (!Array.isArray(list.items)) {
        throw new KubernetesApiError(
          `the list from ${path} has no items array, so "no scans to reconcile" cannot be told from "the answer was not a list"`,
          response.status,
          response.body
        );
      }
      return list.items;
    },

    async patchStatus(namespace: string, name: string, status: ArnikoScanStatus): Promise<void> {
      const path = `${base}/namespaces/${encodeURIComponent(namespace)}/${SCAN_PLURAL}/${encodeURIComponent(name)}/status`;
      // A JSON Patch that replaces the whole status object, not a merge patch.
      // RFC 7386 keeps every key the patch omits, so a second run would inherit
      // the first run's `lastRun`, `partial` and `error`: a clean run would
      // publish the previous run's findings under a `Succeeded` phase. Adding an
      // object member that exists replaces it (RFC 6902 §4.1), which is the
      // rewrite the operator means. The status subresource means this can never
      // touch the spec.
      const body = JSON.stringify([{ op: 'add', path: '/status', value: status }]);
      const response = await transport(config, 'PATCH', path, body, 'application/json-patch+json');
      parseObject('PATCH', path, response);
    },

    async whoAmI(namespace: string): Promise<string> {
      // Reads the resources the operator will read, at the path it will read
      // them from. A cluster-scoped probe such as listing namespaces would be
      // refused for the namespaced Role these manifests grant, so an operator
      // that is correctly installed would refuse to start. This checks the
      // credential, the CA and the permission in one call, and an empty list is
      // a real answer rather than a failure.
      const path = `${base}/namespaces/${encodeURIComponent(namespace)}/${SCAN_PLURAL}`;
      const response = await transport(config, 'GET', path);
      const list = parseObject<{ items?: ArnikoScanResource[] }>('GET', path, response);
      if (!Array.isArray(list.items)) {
        throw new KubernetesApiError(
          `the list from ${path} has no items array, so the operator cannot tell an empty namespace from a refused one`,
          response.status,
          response.body
        );
      }
      return `the service account can list ${SCAN_PLURAL} in ${namespace}: ${list.items.length} found`;
    },
  };
}
