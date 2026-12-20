/**
 * OpenAPI / Swagger discovery.
 *
 * Probes `/openapi.json` then `/swagger.json` through the scoped fetcher and
 * normalises whatever document answers into operations: method, path,
 * parameters (path-level merged with operation-level, local `$ref`s resolved)
 * and whether the operation declares a security requirement. A probe that
 * 404s, is denied, or does not parse is recorded in `unreachable`, never
 * silently treated as "no API here" — the two are indistinguishable from
 * outside, and only one of them is true.
 */

import {
  addUnreachable,
  fetchScoped,
  httpFailureReason,
  type FetchContext,
  type ParamIn,
  type ReconOperation,
  type ReconParam,
} from './http.js';

export const DEFAULT_OPENAPI_PATHS: readonly string[] = ['/openapi.json', '/swagger.json'];

const HTTP_METHODS = new Set(['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function resolveRef(doc: unknown, ref: string): unknown {
  if (!ref.startsWith('#/')) return undefined;
  let current: unknown = doc;
  for (const segment of ref.slice(2).split('/')) {
    const key = segment.replace(/~1/g, '/').replace(/~0/g, '~');
    if (!isRecord(current)) return undefined;
    current = current[key];
  }
  return current;
}

function deref(doc: unknown, value: unknown): unknown {
  if (isRecord(value) && typeof value.$ref === 'string') return resolveRef(doc, value.$ref);
  return value;
}

function paramType(doc: unknown, raw: Record<string, unknown>): string | undefined {
  const schema = deref(doc, raw.schema);
  if (isRecord(schema) && typeof schema.type === 'string') return schema.type;
  if (isRecord(schema) && isRecord(schema.items)) {
    const items = deref(doc, schema.items);
    if (isRecord(items) && typeof items.type === 'string') return `array<${items.type}>`;
  }
  return undefined;
}

function toParam(doc: unknown, rawValue: unknown): ReconParam | null {
  const raw = deref(doc, rawValue);
  if (!isRecord(raw) || typeof raw.name !== 'string') return null;
  const where = typeof raw.in === 'string' ? raw.in : 'query';
  const allowed: ParamIn[] = ['query', 'header', 'path', 'cookie', 'body', 'form'];
  return {
    name: raw.name,
    in: (allowed as string[]).includes(where) ? (where as ParamIn) : 'query',
    required: raw.required === true,
    type: paramType(doc, raw),
  };
}

function collectParams(doc: unknown, pathItem: Record<string, unknown>, operation: Record<string, unknown>): ReconParam[] {
  const params: ReconParam[] = [];
  const seen = new Set<string>();
  const addAll = (list: unknown): void => {
    if (!Array.isArray(list)) return;
    for (const entry of list) {
      const param = toParam(doc, entry);
      if (!param) continue;
      const key = `${param.in}:${param.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      params.push(param);
    }
  };
  addAll(pathItem.parameters);
  addAll(operation.parameters);
  const body = operation.requestBody;
  if (isRecord(body)) {
    const content = isRecord(body.content) ? Object.keys(body.content)[0] : undefined;
    if (!seen.has('body:body')) {
      params.push({ name: 'body', in: 'body', required: body.required === true, type: content });
    }
  }
  return params;
}

function authFor(doc: Record<string, unknown>, operation: Record<string, unknown>): ReconOperation['auth'] {
  const security = operation.security ?? doc.security;
  return Array.isArray(security) && security.length > 0 ? 'required' : 'none';
}

/** Normalise an OpenAPI/Swagger document into operations. Pure. */
export function normalizeOpenApi(doc: unknown, sourceUrl: string): ReconOperation[] {
  if (!isRecord(doc) || !isRecord(doc.paths)) return [];
  const operations: ReconOperation[] = [];
  for (const [path, pathValue] of Object.entries(doc.paths)) {
    if (!isRecord(pathValue)) continue;
    for (const [methodKey, opValue] of Object.entries(pathValue)) {
      const method = methodKey.toLowerCase();
      if (!HTTP_METHODS.has(method) || !isRecord(opValue)) continue;
      operations.push({
        method: method.toUpperCase(),
        path,
        state: 'present',
        source: 'openapi',
        parameters: collectParams(doc, pathValue, opValue),
        auth: authFor(doc, opValue),
        detail: typeof opValue.operationId === 'string' ? opValue.operationId : `declared in ${sourceUrl}`,
      });
    }
  }
  return operations;
}

/**
 * Probe the well-known document paths. Stops at the first document that
 * parses as OpenAPI/Swagger; every other outcome is recorded as unreachable.
 */
export async function discoverOpenApi(
  baseUrl: URL,
  ctx: FetchContext,
  paths: readonly string[] = DEFAULT_OPENAPI_PATHS,
): Promise<ReconOperation[]> {
  for (const probePath of paths) {
    const probeUrl = new URL(probePath, baseUrl.href);
    const response = await fetchScoped(ctx, probeUrl, 'GET');
    if (!response) continue;
    const failure = httpFailureReason(response.status);
    if (failure) {
      addUnreachable(ctx, probeUrl.href, failure);
      continue;
    }
    let doc: unknown;
    try {
      doc = JSON.parse(response.body) as unknown;
    } catch (error) {
      addUnreachable(ctx, probeUrl.href, `invalid-openapi-document: not JSON (${error instanceof Error ? error.message : String(error)})`);
      continue;
    }
    if (!isRecord(doc) || (typeof doc.openapi !== 'string' && typeof doc.swagger !== 'string') || !isRecord(doc.paths)) {
      addUnreachable(ctx, probeUrl.href, 'invalid-openapi-document: JSON without openapi/swagger version and paths');
      continue;
    }
    return normalizeOpenApi(doc, probeUrl.href);
  }
  return [];
}
