/**
 * The commands the pages publish, checked against the options the CLI accepts.
 *
 * A page that documents a flag the binary rejects is an artefact describing
 * software that is not there. It reads exactly like a working instruction, and
 * the reader's next step is to believe the tool is broken. This repository has
 * shipped that once already, in the other direction: a page and a CLI that
 * disagreed, noticed only when a regeneration command was typed.
 *
 * So the commands in the benchmark pages are read here and every `--flag` in
 * them is checked against `BENCHMARK_FLAGS`. A flag that exists in neither is a
 * failure with the page and the token, not a warning.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { BENCHMARK_FLAGS } from '../../src/benchmark/cli.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));

/** The pages whose code blocks are commands a reader will run. */
const PAGES = ['docs/benchmark-suites.md', 'docs/benchmarks.md'];

/** Flags that belong to another command in the same block, such as `pnpm build`. */
const NOT_OURS = new Set<string>();

function commandsIn(text: string): string[] {
  const blocks = [...text.matchAll(/```[a-z]*\n([\s\S]*?)```/g)].map((match) => match[1] ?? '');
  return blocks.flatMap((block) =>
    block
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.includes('arniko benchmark'))
  );
}

describe('the benchmark pages document options the CLI accepts', () => {
  it('names every flag a published command uses', () => {
    const unknown: string[] = [];
    let checked = 0;
    for (const page of PAGES) {
      const text = readFileSync(join(REPO, page), 'utf8');
      for (const command of commandsIn(text)) {
        // A continuation line belongs to the command above it.
        for (const token of command.match(/--[a-z][a-z-]*/g) ?? []) {
          const name = token.replace(/^--/, '');
          checked += 1;
          if (!BENCHMARK_FLAGS.has(name) && !NOT_OURS.has(name)) unknown.push(`${page}: ${command} → ${token}`);
        }
      }
    }
    // A page with no command in it would make this test vacuous.
    expect(checked).toBeGreaterThan(4);
    expect(unknown).toEqual([]);
  });
});
