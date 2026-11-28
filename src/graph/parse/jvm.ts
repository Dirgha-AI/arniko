/**
 * What Java, Kotlin and Scala share.
 *
 * The three run on one virtual machine and one package model, and the graph
 * decisions that depend on that model are identical for all of them. A type is
 * named by its package plus its simple name, so cross-file binding is the same
 * problem. A JVM web handler is declared by an annotation or by an override of
 * a container's contract, never by a call. `MessageDigest.getInstance("MD5")` is
 * the same weakness written three ways.
 *
 * Only those decisions live here. Each extractor keeps its own AST walk, because
 * Kotlin's `?.` and Scala's `infix_expression` are not Java's `field_access`, and
 * an abstraction over three grammars that hid those differences would need a hook
 * for every one of them.
 */

import type { FuncRec, RouteRec } from '../types.js';

/** Spring MVC mapping annotations, and the verb each declares. */
export const SPRING_VERBS: Record<string, string> = {
  GetMapping: 'GET',
  PostMapping: 'POST',
  PutMapping: 'PUT',
  PatchMapping: 'PATCH',
  DeleteMapping: 'DELETE',
  RequestMapping: 'ANY',
};

/**
 * Jakarta REST annotations.
 *
 * `@GET` is four characters long and any library may define it, so these verbs
 * are only read for a file whose imports name the JAX-RS package. A route we
 * invent is an entry point we never had, and an entry point is what makes a
 * finding `reachable`.
 */
export const JAXRS_VERBS: Record<string, string> = {
  GET: 'GET',
  POST: 'POST',
  PUT: 'PUT',
  PATCH: 'PATCH',
  DELETE: 'DELETE',
  HEAD: 'HEAD',
  OPTIONS: 'OPTIONS',
};

/**
 * A servlet's own contract names its verbs. `doGet` is GET because the
 * container calls it for a GET, not because a call in this repository says so.
 */
export const SERVLET_VERBS: Record<string, string> = {
  doGet: 'GET',
  doPost: 'POST',
  doPut: 'PUT',
  doDelete: 'DELETE',
  doHead: 'HEAD',
  doOptions: 'OPTIONS',
  doTrace: 'TRACE',
  service: 'SERVICE',
};

/**
 * Play controller bases, by the simple name the source writes.
 *
 * Play dispatches from `conf/routes`, a file the graph never walks, so a
 * controller's methods have no registration to read. The base class is the
 * contract that remains: a method of a class extending one of these is called by
 * the framework and by nothing else in the source tree.
 *
 * The list is exact. A pattern matched `LegacyBaseController` and every other
 * name that happens to end in `BaseController`, and each of those became a
 * handler with attacker-controlled parameters.
 */
const PLAY_BASES = new Set([
  'AbstractController',
  'InjectedController',
  'BaseController',
  'Controller',
  'MessagesBaseController',
  'MessagesAbstractController',
]);

const SERVLET_BASES = /(HttpServlet|GenericServlet|HttpJspBase|Servlet)$/;

/** The bare name of an annotation as written, without the `@`, arguments or package. */
export function annotationName(raw: string): string {
  const name = /^@([A-Za-z_][\w.]*)/.exec(raw)?.[1] ?? '';
  return name.split('.').pop() ?? '';
}

/** The first string literal an annotation carries, which is its path when it has one. */
export function annotationPath(raw: string | null): string | null {
  if (!raw) return null;
  const quoted = /"([^"]*)"/.exec(raw);
  return quoted?.[1] ?? null;
}

/** True when the imports name the JAX-RS package, so `@GET` means a route. */
export function importsJaxrs(sources: string[]): boolean {
  return sources.some((source) => source.startsWith('jakarta.ws.rs') || source.startsWith('javax.ws.rs'));
}

/** True when the class extends a servlet base, so its verbs are called by the container. */
export function isServletBase(base: string): boolean {
  return SERVLET_BASES.test(base.split('.').pop() ?? base);
}

/** True when the class extends a Play controller, so its methods are handlers. */
export function isPlayController(bases: string[]): boolean {
  return bases.some((base) => PLAY_BASES.has(base.split('.').pop() ?? base));
}

/**
 * The routes one handler's annotations declare.
 *
 * `@RequestMapping("/x")` on the class supplies the prefix; a method's own
 * annotation supplies the rest. Only names in `verbs` count, so a file using
 * Spring annotations never gains a route from an unrelated `@GET`.
 */
export function annotationRoutes(fn: FuncRec, options: {
  framework: string;
  classPrefix: string | null;
  verbs: Record<string, string>;
  /**
   * Jakarta REST separates the verb from the path: `@GET` names the method and
   * `@Path("/run")` beside it names the route. Spring puts the path in the
   * mapping annotation itself, so this only applies where the framework is JAX-RS.
   */
  jaxrs?: boolean;
}): RouteRec[] {
  const out: RouteRec[] = [];
  const siblingPath = options.jaxrs
    ? fn.decorators.map((entry) => (annotationName(entry) === 'Path' ? annotationPath(entry) : null)).find((entry) => entry !== null) ?? null
    : null;
  for (const annotation of fn.decorators) {
    const verb = options.verbs[annotationName(annotation)];
    if (!verb) continue;
    const path = annotationPath(annotation) ?? siblingPath ?? '';
    out.push({
      framework: options.framework,
      verb: verb === 'ANY' ? 'REQUEST' : verb,
      path: `${options.classPrefix ?? ''}${path}`,
      handlerId: fn.id,
      router: options.framework,
      line: fn.startLine,
    });
  }
  return out;
}

/** The class-level prefix a Spring or JAX-RS mapping declares, when it declares one. */
export function classPrefixOf(annotations: string[]): string | null {
  for (const annotation of annotations) {
    const name = annotationName(annotation);
    if (name === 'RequestMapping' || name === 'Path') {
      const path = annotationPath(annotation);
      if (path !== null) return path;
    }
  }
  return null;
}

/**
 * A servlet is registered by its container, not by a call.
 *
 * `class X extends HttpServlet` with a `doGet`/`doPost` override is reachable
 * from an HTTP request exactly as a Spring handler is, and the container's own
 * contract names the verbs. Without this the whole servlet webapp the OWASP
 * suites are built from has no entry point at all, and every finding in it would
 * be called unreachable — a claim about our coverage pretending to be a claim
 * about the code.
 */
export function servletRoutes(className: string, bases: string[], methods: FuncRec[], annotationTexts: string[]): RouteRec[] {
  const servlet = bases.some((base) => isServletBase(base));
  const webServlet = annotationTexts.find((entry) => /^@WebServlet\b/.test(entry)) ?? null;
  if (!servlet && !webServlet) return [];
  const path = annotationPath(webServlet) ?? `/${className}`;
  const out: RouteRec[] = [];
  for (const method of methods) {
    const verb = SERVLET_VERBS[method.name];
    if (!verb) continue;
    out.push({ framework: 'servlet', verb, path, handlerId: method.id, router: className, line: method.startLine });
  }
  return out;
}

/**
 * A Play controller action.
 *
 * `conf/routes` is not source this graph reads, and Play has no
 * class-name-to-URL convention, so this records the handler and no path: the
 * entry reads `play HANDLER HomeController.wipe`, which is what the source says.
 * Writing a URL here would put a route in a report that no Play application
 * serves.
 *
 * `private` methods are skipped for the same reason: Play routes through
 * `conf/routes`, which cannot name a private method, so one is not a handler.
 */
export function playRoutes(className: string, bases: string[], methods: FuncRec[], privateNames: ReadonlySet<string>): RouteRec[] {
  if (!isPlayController(bases)) return [];
  const out: RouteRec[] = [];
  for (const method of methods) {
    if (method.name.startsWith('<') || privateNames.has(method.name)) continue;
    out.push({
      framework: 'play',
      verb: 'HANDLER',
      path: `${className}.${method.name}`,
      handlerId: method.id,
      router: className,
      line: method.startLine,
    });
  }
  return out;
}

/**
 * Whether a weak-algorithm sink is a finding at all.
 *
 * One rule, and only one: a weak-algorithm sink whose algorithm is a literal
 * that is *not* weak is the fix, not the bug. `MessageDigest.getInstance("SHA-512")`
 * is the safe twin of `MessageDigest.getInstance("MD5")` in the same suite, and a
 * table that ignored the argument would call both a sink. `null` means the
 * argument was not a plain literal, which is a value we cannot read — so the
 * call stays a sink rather than being cleared on evidence we do not have.
 */
export function weakAlgorithmNamed(literal: string | null): boolean {
  if (literal === null) return true;
  return /(md2|md4|md5|sha-?1|sha1|des|desede|rc2|rc4|blowfish)/i.test(literal);
}

/** The text of a Kotlin, Scala or Java string literal, without its quotes or prefixes. */
export function unquote(raw: string): string {
  return raw.replace(/^"|"$/g, '');
}

/** True when the name is spelled like a JVM type, which is how Kotlin writes a constructor. */
export function looksLikeTypeName(name: string): boolean {
  return /^[A-Z][A-Za-z0-9_]*$/.test(name);
}
