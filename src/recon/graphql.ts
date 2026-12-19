/**
 * GraphQL introspection discovery.
 *
 * POSTs a standard introspection query to `/graphql`. When introspection is
 * enabled, each root field (query/mutation/subscription) becomes an operation:
 * POST to the endpoint, parameters from the field's arguments, auth `unknown`
 * — introspection says nothing about authentication, and guessing would be
 * exactly the silent claim this module exists not to make. When introspection
 * is disabled or absent, the probe is recorded in `unreachable` with the
 * server's own error message when it gives one.
 */

import {
  addUnreachable,
  fetchScoped,
  httpFailureReason,
  type FetchContext,
  type ReconOperation,
  type ReconParam,
} from './http.js';

export const DEFAULT_GRAPHQL_PATHS: readonly string[] = ['/graphql'];

const ROOT_FIELD = `
  __typename
  name
  args { name type { kind name ofType { kind name ofType { kind name } } } }
`;

export const INTROSPECTION_QUERY = `query ArnikoIntrospection {
  __schema {
    queryType { name fields { ${ROOT_FIELD} } }
    mutationType { name fields { ${ROOT_FIELD} } }
    subscriptionType { name fields { ${ROOT_FIELD} } }
  }
}`;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function namedType(type: unknown): { name: string; required: boolean } {
  let required = false;
  let current: unknown = type;
  for (let depth = 0; depth < 8; depth += 1) {
    if (!isRecord(current)) break;
    if (current.kind === 'NON_NULL') {
      required = true;
      current = current.ofType;
      continue;
    }
    if (current.kind === 'LIST') {
      current = current.ofType;
      continue;
    }
    break;
  }
  const name = isRecord(current) && typeof current.name === 'string' ? current.name : 'unknown';
  return { name, required };
}

interface RootField {
  readonly name: string;
  readonly args: readonly ReconParam[];
}

function rootFields(rootType: unknown): RootField[] {
  if (!isRecord(rootType) || !Array.isArray(rootType.fields)) return [];
  const fields: RootField[] = [];
  for (const entry of rootType.fields) {
    if (!isRecord(entry) || typeof entry.name !== 'string') continue;
    const args: ReconParam[] = [];
    if (Array.isArray(entry.args)) {
      for (const arg of entry.args) {
        if (!isRecord(arg) || typeof arg.name !== 'string') continue;
        const type = namedType(arg.type);
        args.push({ name: arg.name, in: 'body', required: type.required, type: type.name });
      }
    }
    fields.push({ name: entry.name, args });
  }
  return fields;
}

/** Normalise an introspection result into operations. Pure. */
export function normalizeIntrospection(schema: unknown, endpointPath: string): ReconOperation[] {
  if (!isRecord(schema)) return [];
  const operations: ReconOperation[] = [];
  const roots: Array<[string, unknown]> = [
    ['query', schema.queryType],
    ['mutation', schema.mutationType],
    ['subscription', schema.subscriptionType],
  ];
  for (const [kind, rootType] of roots) {
    for (const field of rootFields(rootType)) {
      operations.push({
        method: 'POST',
        path: endpointPath,
        state: 'present',
        source: 'graphql',
        parameters: field.args,
        auth: 'unknown',
        detail: `${kind}:${field.name}`,
      });
    }
  }
  return operations;
}

/**
 * Probe the GraphQL endpoints for introspection. Stops at the first endpoint
 * that answers with a schema; every other outcome is recorded as unreachable.
 */
export async function discoverGraphql(
  baseUrl: URL,
  ctx: FetchContext,
  paths: readonly string[] = DEFAULT_GRAPHQL_PATHS,
): Promise<ReconOperation[]> {
  for (const probePath of paths) {
    const probeUrl = new URL(probePath, baseUrl.href);
    const response = await fetchScoped(ctx, probeUrl, 'POST', {
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ query: INTROSPECTION_QUERY, operationName: 'ArnikoIntrospection' }),
    });
    if (!response) continue;
    const failure = httpFailureReason(response.status);
    if (failure) {
      addUnreachable(ctx, probeUrl.href, failure);
      continue;
    }
    let doc: unknown;
    try {
      doc = JSON.parse(response.body) as unknown;
    } catch {
      addUnreachable(ctx, probeUrl.href, 'invalid-graphql-response: not JSON');
      continue;
    }
    const schema = isRecord(doc) && isRecord(doc.data) ? doc.data.__schema : undefined;
    if (!isRecord(schema)) {
      let detail = 'response carries no __schema';
      if (isRecord(doc) && Array.isArray(doc.errors)) {
        const first = doc.errors.find((entry) => isRecord(entry) && typeof entry.message === 'string');
        if (isRecord(first) && typeof first.message === 'string') detail = first.message;
      }
      addUnreachable(ctx, probeUrl.href, `introspection-unavailable: ${detail}`);
      continue;
    }
    const operations = normalizeIntrospection(schema, probeUrl.pathname || '/');
    if (operations.length === 0) {
      addUnreachable(ctx, probeUrl.href, 'introspection-unavailable: schema declares no root fields');
      continue;
    }
    return operations;
  }
  return [];
}
