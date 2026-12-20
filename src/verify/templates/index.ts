/**
 * Template registry: one generator per CWE, and nothing for a CWE that has
 * none. A missing template is an inconclusive result with a reason, never an
 * extrapolation from the templates that do exist.
 */

import type { ResolvedTarget, SupportedCwe } from '../types.js';
import { codeInjection } from './code-injection.js';
import { commandInjection } from './command-injection.js';
import { pathTraversal } from './path-traversal.js';
import { sqlInjection } from './sql-injection.js';
import { ssrf } from './ssrf.js';
import { xss } from './xss.js';
import type { TemplateResult } from './shared.js';

export const TEMPLATES: Record<SupportedCwe, (target: ResolvedTarget, runId: string) => TemplateResult> = {
  'CWE-89': sqlInjection,
  'CWE-78': commandInjection,
  'CWE-22': pathTraversal,
  'CWE-95': codeInjection,
  'CWE-79': xss,
  'CWE-918': ssrf,
};
