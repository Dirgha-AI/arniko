/**
 * Loading the check pack.
 *
 * The checks ship as YAML beside the rule pack because a check is data: an id, a
 * resource type, a tree of conditions. A file that does not validate fails the
 * scan — an operator name that the engine does not implement would otherwise
 * make a check silently pass, which is the same false-clean defect in a new
 * place.
 */

import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { parseYamlLimited, readFileLimited } from '../safety/input-limits.js';
import { z } from 'zod';
import { IAC_FRAMEWORKS } from './types.js';
import { compileRegex, OPERATORS, type CheckDefinition, type Condition, type Definition } from './policy.js';

const OperatorSchema = z.enum(OPERATORS);

const ConditionSchema: z.ZodType<Condition> = z.lazy(() =>
  z.union([
    z.object({
      cond_type: z.literal('attribute'),
      resource_types: z.array(z.string()).optional(),
      attribute: z.string().min(1),
      operator: OperatorSchema,
      value: z.unknown().optional(),
      when_missing: z.enum(['pass', 'fail']).optional(),
    }) as unknown as z.ZodType<Condition>,
    z.object({
      cond_type: z.literal('connection'),
      resource_types: z.array(z.string()).optional(),
      connected_resource_types: z.array(z.string()).min(1),
      operator: z.enum(['exists', 'not_exists']),
    }) as unknown as z.ZodType<Condition>,
    z.object({
      cond_type: z.literal('filter'),
      attribute: z.literal('resource_type'),
      operator: z.enum(['within', 'not_within']),
      value: z.array(z.string()).min(1),
    }) as unknown as z.ZodType<Condition>,
  ]),
) as z.ZodType<Condition>;

const DefinitionSchema: z.ZodType<Definition> = z.lazy(() =>
  z.union([
    ConditionSchema,
    z.object({ and: z.array(DefinitionSchema).min(1) }),
    z.object({ or: z.array(DefinitionSchema).min(1) }),
    z.object({ not: DefinitionSchema }),
  ]),
) as z.ZodType<Definition>;

const CheckSchema = z.object({
  id: z.string().min(3),
  name: z.string().min(10),
  framework: z.enum(IAC_FRAMEWORKS),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
  category: z.string().min(2),
  resource_types: z.array(z.string()).min(1),
  guideline: z.string().optional(),
  /** The Checkov check this one reimplements, when it does. */
  checkov: z.string().optional(),
  definition: DefinitionSchema,
});

/**
 * Exported so an extension bundle can load a customer's pack with the same
 * schema the shipped pack is held to. One format, one validator: a second
 * parser for the same vocabulary would drift from this one.
 */
export const PackSchema = z.object({ checks: z.array(CheckSchema).min(1) });

export interface CheckPack {
  checks: CheckDefinition[];
  /** The files the pack came from, so the scan can name its own input. */
  files: string[];
}

export function loadChecks(directory: string): CheckPack {
  let files: string[];
  try {
    files = readdirSync(directory).filter((file) => file.endsWith('.yml') || file.endsWith('.yaml')).sort();
  } catch (error) {
    throw new Error(`the IaC check pack is missing at ${directory}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (files.length === 0) throw new Error(`the IaC check pack at ${directory} holds no check file`);

  const checks: CheckDefinition[] = [];
  const used: string[] = [];
  const ids = new Set<string>();

  for (const file of files) {
    const text = readFileLimited(join(directory, file), file);
    let parsed: unknown;
    try {
      parsed = parseYamlLimited(text, file);
    } catch (error) {
      throw new Error(`${file} could not be loaded: ${error instanceof Error ? error.message : String(error)}`);
    }
    const result = PackSchema.safeParse(parsed);
    if (!result.success) {
      const issue = result.error.issues[0];
      throw new Error(`${file} does not validate: ${issue?.path.join('.')} ${issue?.message}`);
    }
    for (const check of result.data.checks) {
      if (ids.has(check.id)) throw new Error(`duplicate IaC check id ${check.id} in ${file}`);
      ids.add(check.id);
      checks.push(check);
    }
    used.push(file);
  }

  // A regex the engine cannot compile would throw mid-scan, after some checks
  // had already run. It is refused here, where the message can name the check.
  for (const check of checks) {
    for (const pattern of regexesIn(check.definition)) {
      try {
        compileRegex(pattern);
      } catch (error) {
        throw new Error(`${check.id} has a regular expression that does not compile (${pattern}): ${error instanceof Error ? error.message : String(error)}`);
      }
    }
  }

  return { checks, files: used };
}

function regexesIn(definition: Definition): string[] {
  if ('and' in definition) return definition.and.flatMap(regexesIn);
  if ('or' in definition) return definition.or.flatMap(regexesIn);
  if ('not' in definition) return regexesIn(definition.not);
  if (definition.cond_type === 'attribute' && (definition.operator === 'regex_match' || definition.operator === 'not_regex_match')) {
    return definition.value === undefined ? [] : [String(definition.value)];
  }
  return [];
}

/** The directory the IaC checks live in, resolved from this module's own location. */
export function checkPackDirectory(packageRoot: string): string {
  return join(packageRoot, 'rules', 'iac');
}
