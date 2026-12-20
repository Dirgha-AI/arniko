/**
 * MCP tool definitions for the engagement lifecycle and suite doctor.
 *
 * These tools are pure definitions with injected dependencies: the planner
 * preview reads the shipped DAST packs and a signed mandate, the doctor probes
 * the suite with the caller's `exec`, and the demo runs the offline fixture
 * harness (or an injected stand-in in tests). Nothing here reaches a network
 * on its own, and a bad call comes back as an error with a named reason rather
 * than an empty or plausible-looking result.
 */

import { MandateParseError, parseMandate } from '../scope/mandate.js';
import { planFromPacks, planSummary } from '../engage/planner.js';
import { runOfflineDemo } from '../engage/demo.js';
import { doctorJson, formatDoctor, runDoctor } from '../suite/doctor.js';
import { execNoShell } from '../suite/exec.js';
import type { ProbeEnvironment } from '../suite/registry.js';
import type { ToolDefinition, ToolResult } from './tools.js';

/** Shape of a tool definition in `src/mcp/tools.ts`. */
export type McpToolDef = ToolDefinition;

/** A tool result that names why the call was refused. */
export interface EngageToolError extends ToolResult {
  isError: true;
  reason: string;
  message: string;
}

export interface EngageToolDeps {
  /** Process runner used by the suite doctor. Defaults to the no-shell runner. */
  readonly exec?: ProbeEnvironment['exec'];
  /** Platform passed to the suite doctor. Defaults to the current platform. */
  readonly platform?: NodeJS.Platform;
  /** Offline demo runner; tests inject a stand-in so no fixture servers spawn. */
  readonly runDemo?: (options?: { readonly quiet?: boolean }) => Promise<{ exitCode: number; lines: string[] }>;
}

const DEMO_TOOL = 'arniko_engage_demo';
const PLAN_TOOL = 'arniko_plan_preview';
const DOCTOR_TOOL = 'arniko_suite_doctor';

export function engageToolDefinitions(): McpToolDef[] {
  return [
    {
      name: DEMO_TOOL,
      description:
        'Run the offline engagement demo against the local dast-app fixture and return the answer-key lines, scope refusal, and fixed-twin verdict. No arguments; it touches only the loopback fixture servers, never an external target.',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true },
    },
    {
      name: PLAN_TOOL,
      description:
        'Preview the deterministic engagement plan built from the shipped DAST packs and a mandate document. Returns one summary line per probe naming its step id, class, oracle, method and path. The mandate is parsed, not signature-verified: a preview sends no request, and the run verifies it before any engagement is created. Requires the mandate as a JSON string; classes optionally narrows the packs.',
      inputSchema: {
        type: 'object',
        properties: {
          mandate: {
            type: 'string',
            description: 'Signed mandate document as a JSON string.',
          },
          classes: {
            type: 'array',
            items: { type: 'string' },
            description: 'Attack classes to include, e.g. ["bola", "path-traversal"]. Defaults to every shipped pack.',
          },
        },
        required: ['mandate'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true },
    },
    {
      name: DOCTOR_TOOL,
      description:
        'Report which suite modules are installed, their versions, and the reason for any missing module. A missing required module is reported plainly, never as a clean suite. No arguments.',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true },
    },
  ];
}

function textResult(text: string, structuredContent?: unknown): ToolResult {
  return {
    content: [{ type: 'text', text }],
    ...(structuredContent !== undefined ? { structuredContent } : {}),
  };
}

function errorResult(reason: string, message: string): EngageToolError {
  return {
    content: [{ type: 'text', text: `${reason}: ${message}` }],
    structuredContent: { reason, message },
    isError: true,
    reason,
    message,
  };
}

async function engageDemo(deps: EngageToolDeps): Promise<ToolResult> {
  const runDemo = deps.runDemo ?? runOfflineDemo;
  const outcome = await runDemo({ quiet: true });
  return {
    ...textResult(outcome.lines.join('\n'), outcome),
    ...(outcome.exitCode !== 0 ? { isError: true } : {}),
  };
}

async function planPreview(
  args: Record<string, unknown>,
  _deps: EngageToolDeps,
): Promise<ToolResult | EngageToolError> {
  const mandateRaw = args['mandate'];
  if (typeof mandateRaw !== 'string' || mandateRaw.trim().length === 0) {
    return errorResult('invalid_args', "'mandate' must be a non-empty JSON string");
  }

  let mandate;
  try {
    mandate = parseMandate(mandateRaw);
  } catch (error) {
    if (error instanceof MandateParseError) return errorResult('invalid_mandate', error.message);
    return errorResult('invalid_mandate', error instanceof Error ? error.message : String(error));
  }

  const classesRaw = args['classes'];
  let classes: string[] | undefined;
  if (classesRaw !== undefined) {
    if (
      !Array.isArray(classesRaw) ||
      classesRaw.some((entry) => typeof entry !== 'string' || entry.trim().length === 0)
    ) {
      return errorResult('invalid_args', "'classes' must be an array of non-empty attack class names");
    }
    classes = classesRaw as string[];
  }

  const plan = planFromPacks({
    id: `mcp-preview-${mandate.id}`,
    mandate,
    ...(classes !== undefined ? { classes } : {}),
  });
  const lines = planSummary(plan);
  return textResult(lines.join('\n'), {
    id: plan.id,
    mandateId: mandate.id,
    ...(classes !== undefined ? { classes } : {}),
    steps: plan.steps.length,
    lines,
  });
}

async function suiteDoctor(deps: EngageToolDeps): Promise<ToolResult> {
  const report = await runDoctor({
    exec: deps.exec ?? execNoShell,
    platform: deps.platform ?? process.platform,
  });
  return textResult(formatDoctor(report).join('\n'), doctorJson(report));
}

/** Runs one engagement MCP tool by name. Bad calls return an error with a named reason. */
export async function callEngageTool(
  name: string,
  args: Record<string, unknown> | undefined,
  deps: EngageToolDeps = {},
): Promise<ToolResult | EngageToolError> {
  // A tool that takes no arguments may be called with none at all.
  const call = args ?? {};
  if (typeof call !== 'object' || call === null || Array.isArray(call)) {
    return errorResult('invalid_args', "'arguments' must be an object");
  }
  try {
    switch (name) {
      case DEMO_TOOL:
        return await engageDemo(deps);
      case PLAN_TOOL:
        return await planPreview(call, deps);
      case DOCTOR_TOOL:
        return await suiteDoctor(deps);
      default:
        return errorResult('unknown_tool', `unknown tool: ${name}`);
    }
  } catch (error) {
    return errorResult('tool_failed', error instanceof Error ? error.message : String(error));
  }
}
