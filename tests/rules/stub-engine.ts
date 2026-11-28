/**
 * A stand-in for the Opengrep binary, for the parts of `arniko rules test` that
 * are about what the command does with a report rather than about what the
 * engine finds.
 *
 * A stub rather than a skip, because the cases that matter most are the ones
 * where the engine misbehaves: it is missing, it rejects a rule, it prints
 * nothing that parses. A working engine cannot produce any of those on purpose.
 */

import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

export interface StubOptions {
  /** The rule id every finding carries. */
  rule?: string;
  /** Which fixture kinds produce a finding. Defaults to `vulnerable`. */
  fireOn?: 'vulnerable' | 'all' | 'none';
  /** Which files the report claims to have read. Defaults to every file. */
  scanned?: 'all' | 'vulnerable' | 'none';
  /** Exit status for the scan. Defaults to 0. */
  exitCode?: number;
  /** Raw stdout, for a report that must not parse. */
  stdout?: string;
  /** Script name, so two stubs in one test do not collide. */
  name?: string;
  /** Sleep before answering, for the timeout case. */
  sleepSeconds?: number;
  /** File the script writes the engine variables of its environment to. */
  envFile?: string;
}

export interface Stub {
  bin: string;
}

const SCRIPT = `#!/bin/sh
if [ "$1" = "--version" ]; then printf '2.0.0\\n'; exit 0; fi
ENV_FILE
SLEEP
target=""
for a in "$@"; do target="$a"; done
printf '{"version":"2.0.0","results":['
first=1
for f in $(find "$target" -type f | sort); do
  case "$f" in
    FIRE_CASE
      if [ $first -eq 0 ]; then printf ','; fi; first=0
      printf '{"check_id":"%s","path":"%s"}' "RULE_ID" "$f"
      ;;
  esac
done
printf '],"errors":[],"paths":{"scanned":['
first=1
for s in $(SCANNED_FIND); do
  if [ $first -eq 0 ]; then printf ','; fi; first=0
  printf '"%s"' "$s"
done
printf ']}}\\n'
exit EXIT_CODE
`;

/** A shell script answering `--version` and `scan` with the report described above. */
export function stubEngine(options: StubOptions = {}): Stub {
  const directory = mkdtempSync(join(tmpdir(), 'arniko-stub-engine-'));
  const bin = join(directory, options.name ?? 'opengrep');

  const fireOn = options.fireOn ?? 'vulnerable';
  const fireCase =
    fireOn === 'all' ? '*)' : fireOn === 'vulnerable' ? '*/vulnerable/*)' : 'nothing-matches-this)';
  const scanned =
    options.scanned === 'none'
      ? ':'
      : options.scanned === 'vulnerable'
        ? `find "$target" -type f -path '*/vulnerable/*' | sort`
        : `find "$target" -type f | sort`;

  const body =
    options.stdout === undefined
      ? SCRIPT.replace('FIRE_CASE', fireCase)
          .replace('SCANNED_FIND', scanned)
          .replaceAll('RULE_ID', options.rule ?? 'arniko.test.python')
          .replace('EXIT_CODE', String(options.exitCode ?? 0))
          .replace('SLEEP', options.sleepSeconds === undefined ? '' : `sleep ${options.sleepSeconds}`)
          .replace(
            'ENV_FILE',
            options.envFile === undefined
              ? ''
              : `env | grep -E '^(SEMGREP_RULES|OPENGREP_RULES)=' > ${options.envFile}`
          )
      : `#!/bin/sh
if [ "$1" = "--version" ]; then printf '2.0.0\\n'; exit 0; fi
cat <<'REPORT'
${options.stdout}
REPORT
exit ${options.exitCode ?? 0}
`;

  writeFileSync(bin, body);
  chmodSync(bin, 0o755);
  return { bin };
}

/** Writes `files` (path → content) under a fresh directory and returns its path. */
export function scratchTree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-rules-fixture-'));
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), content);
  }
  return root;
}
