/**
 * Reading a workflow from text or from a file.
 *
 * YAML 1.2 is a superset of JSON, so one parser reads both formats and one set
 * of limits guards both. The parser is `parseYamlLimited` from `src/safety`,
 * which already refuses an oversized input, an unresolved alias bomb and a
 * document nested past the depth the rest of the product accepts - the same
 * limits a scanner applies to a target it did not write.
 *
 * A parse failure is a refusal with a reason, never an empty document. The
 * loader does not fall back to a default workflow and does not continue with
 * the steps it managed to read: a file that half-parsed is a file nobody can
 * reason about.
 */

import { parseYamlLimited, readFileLimited } from '../safety/input-limits.js';
import { checkWorkflow } from './validate.js';
import type { WorkflowCheck } from './types.js';

/**
 * A workflow is configuration, not data to scan, so its input cap is far below
 * the 8 MiB a target file may reach. A document past this is refused, not
 * truncated.
 */
export const MAX_WORKFLOW_BYTES = 256 * 1024;

/** The depth a workflow document may reach before it is refused. */
const MAX_WORKFLOW_DEPTH = 32;

function reasonFor(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Parses and checks workflow text. `label` names the input in every message. */
export function parseWorkflow(text: string, label = 'workflow'): WorkflowCheck {
  let value: unknown;
  try {
    value = parseYamlLimited(text, label, {
      maxBytes: MAX_WORKFLOW_BYTES,
      maxDepth: MAX_WORKFLOW_DEPTH,
    });
  } catch (error) {
    return {
      ok: false,
      issues: [
        {
          code: 'unsupported_format',
          path: '<document>',
          message: `${label} is not a YAML or JSON workflow: ${reasonFor(error)}`,
        },
      ],
    };
  }
  return checkWorkflow(value, label);
}

/** Reads and checks a workflow file. */
export function loadWorkflow(file: string): WorkflowCheck {
  let text: string;
  try {
    text = readFileLimited(file, file, MAX_WORKFLOW_BYTES);
  } catch (error) {
    return {
      ok: false,
      issues: [
        {
          code: 'unreadable',
          path: file,
          message: `${file} could not be read: ${reasonFor(error)}`,
        },
      ],
    };
  }
  return parseWorkflow(text, file);
}