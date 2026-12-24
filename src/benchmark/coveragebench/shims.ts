/**
 * The stand-in scanner binaries CoverageBench puts on PATH.
 *
 * A benchmark about what the scanner says when a tool is missing, broken or
 * partial cannot depend on which tools happen to be installed on the host. Each
 * shim answers the version probe the way the real tool does and then behaves as
 * the scenario asks: a valid clean report, a crash, a hang, a corrupt version
 * answer, or a report that names its own errors. The scanner under test is the
 * real built CLI; only the third-party binaries are controlled.
 */

import type { ShimKind } from './types.js';

const VERSIONS: Record<string, string> = {
  opengrep: '2.0.0',
  bandit: '1.9.4',
};

const CLEAN_REPORTS: Record<string, string> = {
  opengrep: '{"version":"2.0.0","results":[],"errors":[],"paths":{"scanned":["app.py"]}}',
  bandit: '{"results":[],"errors":[],"metrics":{"_totals":{"loc":0}}}',
};

const CLEAN_NO_FILES_REPORTS: Record<string, string> = {
  opengrep: '{"version":"2.0.0","results":[],"errors":[],"paths":{"scanned":[]}}',
};

const REPORT_WITH_ERRORS: Record<string, string> = {
  bandit:
    '{"results":[],"errors":[{"filename":"app.py","reason":"syntax error"}],"metrics":{"_totals":{"loc":0}}}',
};

/** The shell script for one shim. POSIX only: the harness targets Linux and macOS. */
export function shimScript(tool: string, kind: ShimKind): string {
  const version = VERSIONS[tool];
  if (!version) throw new Error(`coveragebench: no shim is defined for tool '${tool}'`);
  const versionLine = tool === 'bandit' ? `bandit ${version}` : version;
  const probe = `if [ "$1" = "--version" ]; then echo "${versionLine}"; exit 0; fi`;

  switch (kind) {
    case 'clean': {
      const report = CLEAN_REPORTS[tool];
      if (!report) throw new Error(`coveragebench: no clean report is defined for '${tool}'`);
      return `#!/bin/sh\n${probe}\nprintf '%s' '${report}'\nexit 0\n`;
    }
    case 'clean-no-files': {
      const report = CLEAN_NO_FILES_REPORTS[tool];
      if (!report) throw new Error(`coveragebench: 'clean-no-files' is not defined for '${tool}'`);
      return `#!/bin/sh\n${probe}\nprintf '%s' '${report}'\nexit 0\n`;
    }
    case 'crash-exit':
      return `#!/bin/sh\n${probe}\necho "fatal: simulated crash" >&2\nexit 1\n`;
    case 'crash-signal':
      return `#!/bin/sh\n${probe}\nkill -SEGV $$\n`;
    case 'timeout':
      return `#!/bin/sh\n${probe}\nexec /bin/sleep 3600\n`;
    case 'corrupt-version':
      return `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "fatal: version check failed" >&2; exit 1; fi\nprintf '%s' '${CLEAN_REPORTS[tool] ?? '{}'}'\nexit 0\n`;
    case 'report-errors': {
      const report = REPORT_WITH_ERRORS[tool];
      if (!report) throw new Error(`coveragebench: 'report-errors' is not defined for '${tool}'`);
      return `#!/bin/sh\n${probe}\nprintf '%s' '${report}'\nexit 0\n`;
    }
    default: {
      const unknown: never = kind;
      throw new Error(`coveragebench: unknown shim kind '${String(unknown)}'`);
    }
  }
}
