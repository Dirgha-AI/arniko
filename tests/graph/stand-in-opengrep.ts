/**
 * A stand-in scanner that answers the version probe and replays one JSON report.
 *
 * The graph tests drive the real CLI, so the adapter spawns whatever `opengrep`
 * is first on `PATH`. A POSIX shell script is that stand-in on Linux. Windows
 * cannot execute a shebang script with `CreateProcess`, and the adapter resolves
 * a `.cmd` launcher through `spawnTool`; this writes that launcher and a Node
 * payload so the same test runs on both platforms.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function standInOpengrep(prefix: string, payload: unknown, version = '1.50.0'): string {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const empty = '{"results":[],"errors":[],"paths":{"scanned":[]}}';

  if (process.platform === 'win32') {
    const script = path.join(directory, 'opengrep-stub.cjs');
    fs.writeFileSync(
      script,
      `const args = process.argv.slice(2);
if (args[0] === '--version') { console.log(${JSON.stringify(version)}); process.exit(0); }
if (args.some((arg) => arg.includes('rules/python-web'))) {
  process.stdout.write(${JSON.stringify(empty)});
  process.exit(0);
}
process.stdout.write(${JSON.stringify(JSON.stringify(payload, null, 2))});
`,
    );
    fs.writeFileSync(
      path.join(directory, 'opengrep.cmd'),
      `@echo off\r\nnode "%~dp0opengrep-stub.cjs" %*\r\n`,
    );
    return directory;
  }

  const binary = path.join(directory, 'opengrep');
  fs.writeFileSync(
    binary,
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo "${version}"; exit 0; fi
# The default rule set is two packs, so the adapter runs the engine once per
# pack and this stand-in is invoked twice. It models one tool reporting its own
# results: the second pack finds nothing in these fixtures.
case "$*" in
  *rules/python-web*) printf '${empty}'; exit 0 ;;
esac
cat <<'AR_NI_KO_JSON'
${JSON.stringify(payload, null, 2)}
AR_NI_KO_JSON
exit 0
`,
  );
  fs.chmodSync(binary, 0o755);
  return directory;
}
