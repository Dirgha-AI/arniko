/**
 * The IAM policy reader: an exported policy document, judged statement by
 * statement.
 *
 * A policy document is not a resource a plan builds. It is a set of statements,
 * and every one of them is a permission question on its own: a document that
 * grants `s3:*` on one bucket and `*` on every resource has one bad statement,
 * and a check that reads the document as a whole can only say "somewhere in
 * here". So one statement becomes one resource and a finding points at it.
 *
 * Nothing here resolves anything: a policy document holds no expressions. The
 * facts a check cannot state as a single attribute path are computed once in
 * `derivePolicyFacts` and named `_derived.*`, the way the Terraform reader
 * derives the open ports of a security group.
 */

import { parseDocument } from 'yaml';
import type { HclValue } from './hcl.js';
import type { IacResource } from './types.js';
import type { ParsedFile } from './parse.js';

/**
 * Whether a file is a policy document, by what it declares once it is parsed.
 *
 * A grep for `Version` and `Statement` is what this started as, and it was wrong
 * in both directions. `Version` is optional in an IAM policy, so a real document
 * without one was invisible, which is the false-clean class. And a CloudFormation
 * template holding a policy carries both words, so a template that omits
 * `AWSTemplateFormatVersion` — which is also optional — was read as the document
 * inside it.
 *
 * The test is structural instead. A document has a statement list at its root,
 * under one of the wrappers the provider APIs write, and no `Resources` section.
 * The cheap text gate runs first so a tree of unrelated YAML is not parsed twice.
 */
export function isPolicyDocument(text: string): boolean {
  // One cheap text gate before a parse, then the parse decides. A `Resources`
  // text gate was here and it was wrong: unanchored it matched a Sid, a YAML
  // comment and an unrelated key, and each of those dropped a real document.
  // CloudFormation is recognised before this is asked, by the type marker in
  // `frameworkOf`, so a template holding a document is a template.
  if (!/"Statement"\s*:|\bStatement\s*:/m.test(text)) return false;
  const parsed = parseStructured(text);
  return 'value' in parsed && statementsIn(parsed.value) !== null;
}

/**
 * The statements, through the wrappers the provider APIs write.
 *
 * `aws iam get-policy-version` answers one layer down in `PolicyVersion.Document`,
 * `aws iam get-role` puts the trust policy in `AssumeRolePolicyDocument`, and a
 * GCP IAM policy is the document itself. They are one document in four shapes,
 * and every one of them holds the same list.
 */
/**
 * The statements, through the wrappers the provider APIs write.
 *
 * `aws iam get-policy-version` answers one layer down in `PolicyVersion.Document`,
 * `aws iam get-role` puts the trust policy in `Role.AssumeRolePolicyDocument`,
 * and a GCP IAM policy is the document itself. They are one document in several
 * shapes, so the search walks the few keys an API wrapper can use and stops at
 * three levels. Every shape ends at the same `Statement` list.
 */
function statementsIn(value: unknown, depth = 0): unknown[] | null {
  const outer = firstObject(value);
  if (!outer) return null;
  const own = statementList(outer);
  if (own) return own;
  if (depth >= 3) return null;
  for (const [key, child] of Object.entries(outer)) {
    if (!/document|policy|role|version/i.test(key)) continue;
    const found = statementsIn(child, depth + 1);
    if (found) return found;
  }
  return null;
}

/** The statements a document holds, or null when it holds none in a readable shape. */
function statementList(document: Record<string, unknown>): unknown[] | null {
  if (Array.isArray(document.Statement)) return document.Statement;
  if (document.Statement !== undefined && document.Statement !== null && typeof document.Statement === 'object') return [document.Statement];
  return null;
}

function parseStructured(text: string): { value: unknown } | { error: string } {
  try {
    // A `.json` file is JSON whatever it is called, and a YAML loader would read
    // a minified JSON document as one long string.
    return { value: /^\s*[[{]/.test(text) ? (JSON.parse(text) as unknown) : (parseDocument(text).toJS() as unknown) };
  } catch (error) {
    return { error: `the policy document is not valid JSON or YAML: ${error instanceof Error ? error.message : String(error)}` };
  }
}

/**
 * Reads one document into one resource per statement.
 *
 * A document that parses to no statement is unreadable rather than empty: the
 * file was meant to grant something, and a scan that judged nothing and said
 * nothing would report a policy it never read.
 */
export function parsePolicyDocument(rel: string, text: string): ParsedFile {
  const parsed = parseStructured(text);
  if ('error' in parsed) {
    return { resources: [], unreadable: { path: rel, framework: 'iam', reason: parsed.error } };
  }
  const statements = statementsIn(parsed.value);
  if (statements !== null && statements.length === 0) {
    // An empty list is a document that grants nothing, and it is also what a
    // truncated export looks like. Judging nothing and saying nothing would
    // report a policy this scan never read.
    return { resources: [], unreadable: { path: rel, framework: 'iam', reason: 'the document declares no Statement, so there is nothing to judge' } };
  }
  if (statements === null) {
    return {
      resources: [],
      unreadable: {
        path: rel,
        framework: 'iam',
        reason: 'the file is not a policy document: it holds no Statement at its root, under PolicyDocument, Document, PolicyVersion.Document or AssumeRolePolicyDocument',
      },
    };
  }

  const resources: IacResource[] = [];
  statements.forEach((statement, index) => {
    if (!statement || typeof statement !== 'object' || Array.isArray(statement)) {
      return;
    }
    const entry = statement as Record<string, unknown>;
    const sid = typeof entry.Sid === 'string' && entry.Sid !== '' ? entry.Sid : `#${index + 1}`;
    const config = toHclValue(entry) as Record<string, HclValue>;
    config._derived = derivePolicyFacts(entry) as HclValue;
    resources.push({
      framework: 'iam',
      type: 'PolicyStatement',
      name: sid,
      address: `PolicyStatement/${rel}#${sid}`,
      file: rel,
      line: lineOf(text, sid, index),
      config,
      refs: [],
      provider: 'aws',
    });
  });

  if (resources.length === 0) {
    return { resources: [], unreadable: { path: rel, framework: 'iam', reason: `the document's ${statements.length} Statement entries are not objects, so none of them is a statement` } };
  }
  return { resources };
}

function firstObject(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

/**
 * The line a statement starts on, when the file has lines to point at.
 *
 * A Sid is the exact answer where one is written. Without it, the statements
 * appear in the order their `Effect` keys do, so the statement at index `i` takes
 * the `i`-th one. A statement with no `Effect` — the case
 * `ARNIKO_IAM_STATEMENT_EFFECT_DECLARED` exists for — falls back to the
 * `Statement` key, which is the document rather than the statement. JSON exported
 * on one line has a real answer of 1.
 */
function lineOf(text: string, sid: string, index: number): number {
  const named = [`"${sid}"`, `Sid: ${sid}`, `Sid: "${sid}"`];
  const at = sid.startsWith('#')
    ? -1
    : named.map((needle) => text.indexOf(needle)).find((position) => position !== -1) ?? -1;
  const offset = at !== -1 ? at : (nthOccurrence(text, /"?Effect"?\s*:/g, index) ?? text.search(/"Statement"\s*:|Statement\s*:/));
  if (offset === -1) return 1;
  let line = 1;
  for (let position = 0; position < offset; position++) if (text[position] === '\n') line += 1;
  return line;
}

/** Byte offset of the `index`-th match of a global pattern, or null when there are fewer. */
function nthOccurrence(text: string, pattern: RegExp, index: number): number | null {
  pattern.lastIndex = 0;
  let seen = 0;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text)) !== null) {
    if (seen === index) return match.index;
    seen += 1;
  }
  return null;
}

const FULL_WILDCARD = '*';
const SERVICE_WILDCARD = /^[a-z0-9-]+:\*$/i;

/**
 * What a statement grants, as facts a check can read one at a time.
 *
 * Each of these is a question that needs the whole statement to answer: whether
 * an action list holds `*` is not a condition on `Action.*` when `Action` is a
 * string, and whether a statement allows anything at all depends on `Effect`,
 * which is often absent from a document someone typed by hand.
 */
export function derivePolicyFacts(statement: Record<string, unknown>): Record<string, HclValue> {
  const actions = stringsOf(statement.Action);
  const notActions = stringsOf(statement.NotAction);
  const resources = stringsOf(statement.Resource);
  const notResources = stringsOf(statement.NotResource);
  const effect = typeof statement.Effect === 'string' ? statement.Effect.trim() : null;
  const principals = principalValues(statement.Principal);
  const principalCount = Object.keys(principals).length;

  const everyAction = [...actions, ...notActions];
  return {
    effect,
    effect_declared: effect !== null,
    allows: effect !== null && effect.toLowerCase() === 'allow',
    actions: actions as HclValue,
    not_actions: notActions as HclValue,
    resources: resources as HclValue,
    not_resources: notResources as HclValue,
    // The statement denies by naming what it does not cover.
    uses_not_action: notActions.length > 0,
    uses_not_principal: statement.NotPrincipal !== undefined,
    uses_not_resource: notResources.length > 0,
    full_action_wildcard: everyAction.some((action) => action === FULL_WILDCARD),
    service_action_wildcard: everyAction.some((action) => SERVICE_WILDCARD.test(action)),
    wildcard_resource: resources.some((resource) => resource === FULL_WILDCARD) || notResources.length > 0,
    // `Principal: "*"`, `Principal: {"AWS": "*"}` and `Principal: {"AWS": ["*"]}`
    // are one fact: the statement names every principal there is.
    has_principal: principalCount > 0,
    public_principal: Object.keys(principals).length > 0 && Object.values(principals).some((value) => value === true),
    principal_types: Object.keys(principals) as HclValue,
    has_condition: statement.Condition !== undefined && statement.Condition !== null && typeof statement.Condition === 'object' && Object.keys(statement.Condition as object).length > 0,
    assumes_role: everyAction.some((action) => action === 'sts:AssumeRole' || action === 'sts:*' || action === FULL_WILDCARD),
  };
}

/** A field may be one string or a list of them, and both mean the same thing. */
function stringsOf(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is string => typeof entry === 'string');
}

/**
 * The principals a statement names, flattened to `type: value`.
 *
 * A value of `true` marks the wildcard, so `public_principal` is a question about
 * the map rather than a nested condition on a shape that may be a string.
 */
function principalValues(principal: unknown): Record<string, boolean> {
  const out: Record<string, boolean> = {};
  if (typeof principal === 'string') {
    out.any = principal === FULL_WILDCARD;
    return out;
  }
  const asObject = firstObject(principal);
  if (!asObject) return out;
  for (const [kind, value] of Object.entries(asObject)) {
    out[kind] = stringsOf(value).includes(FULL_WILDCARD) || value === FULL_WILDCARD;
  }
  return out;
}

function toHclValue(value: unknown): HclValue {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return value;
  if (Array.isArray(value)) return value.map((entry) => toHclValue(entry));
  if (typeof value === 'object') {
    const out: Record<string, HclValue> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) out[key] = toHclValue(entry);
    return out;
  }
  return String(value);
}
