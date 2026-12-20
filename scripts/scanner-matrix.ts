#!/usr/bin/env node
/**
 * Regenerate or check the rule/language matrix.
 *
 *   node --import tsx scripts/scanner-matrix.ts          rewrite the artifacts
 *   node --import tsx scripts/scanner-matrix.ts --check  exit 1 when stale
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  RULE_MATRIX_JSON,
  RULE_MATRIX_SCHEMA,
  RULE_MATRIX_DOC,
  buildRuleMatrix,
  renderRuleMatrixMarkdown,
} from '../src/benchmark/ruleMatrix.js';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const jsonPath = join(REPO, RULE_MATRIX_JSON);
const docPath = join(REPO, RULE_MATRIX_DOC);

const matrix = buildRuleMatrix();
const json = `${JSON.stringify(matrix, null, 2)}\n`;
const doc = renderRuleMatrixMarkdown(matrix);

function readOrEmpty(path: string): string {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return '';
  }
}

const stale: string[] = [];
if (readOrEmpty(jsonPath) !== json) stale.push(RULE_MATRIX_JSON);
if (readOrEmpty(docPath) !== doc) stale.push(RULE_MATRIX_DOC);

if (process.argv.includes('--check')) {
  if (stale.length > 0) {
    console.error(`the rule matrix is stale in ${stale.join(' and ')}; run node --import tsx scripts/scanner-matrix.ts`);
    process.exit(1);
  }
  console.log(`rule matrix matches ${matrix.schema}: ${matrix.scanners['arniko-secrets'].pack.rules} secret rules, ${matrix.scanners['arniko-iac'].totalChecks} IaC checks, ${matrix.scanners['first-party-sast'].packs.length} SAST packs`);
} else {
  mkdirSync(dirname(jsonPath), { recursive: true });
  mkdirSync(dirname(docPath), { recursive: true });
  writeFileSync(jsonPath, json);
  writeFileSync(docPath, doc);
  console.log(`rewrote ${RULE_MATRIX_JSON} and ${RULE_MATRIX_DOC} for ${matrix.schema}`);
}
