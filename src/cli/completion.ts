/**
 * Shell completion, generated from one table.
 *
 * The table below is the only place the command and flag names are written for
 * completion. Bash, Zsh and Fish scripts are rendered from it, so the three
 * cannot disagree with each other, and `packaging/completions/` holds the
 * rendered files a package installs.
 *
 * A completion that offers a flag the parser refuses is worse than none: the
 * user types it, the shell suggests it, and the run exits 2. `tests/packaging/
 * completion.test.ts` runs every flag in this table through the real parser and
 * every command through the real dispatch, so the table cannot drift from the
 * CLI without a test failing.
 */

import { FINDING_STATES, SEVERITIES } from '../contract/types.js';

export const SHELLS = ['bash', 'zsh', 'fish'] as const;
export type Shell = (typeof SHELLS)[number];

export interface CompletionCommand {
  name: string;
  summary: string;
  flags: string[];
}

/** Flags every command takes, because the argument parser reads them first. */
export const GLOBAL_FLAGS = ['--help', '-h', '--version', '-v'];

/** Flags whose value is a closed list, so completion can offer the values. */
export const FLAG_VALUES: Record<string, readonly string[]> = {
  '--scope': ['diff', 'head'],
  '--shell': SHELLS,
  '--graph-state': FINDING_STATES,
  '--ecosystem': ['npm', 'pypi', 'maven', 'cargo', 'go'],
  '--framework': ['terraform', 'kubernetes', 'dockerfile', 'cloudformation'],
  '--severity': [...SEVERITIES, 'ERROR', 'WARNING', 'INFO'],
  '--template': ['github', 'gitlab', 'bitbucket', 'azure', 'jenkins', 'circleci'],
};

/**
 * The values a completion offers, read from the registries that own them.
 *
 * `--tools` comes from the scanner registry and `--format` from the exporter
 * registry. Neither is copied into this file: a format added to the registry is
 * completable, and one removed stops being offered.
 */
export interface CompletionSources {
  scanners: string[];
  formats: string[];
}

/**
 * Flags whose value list is narrower for one command than for the rest.
 *
 * `sbom` writes CycloneDX and SPDX, not the nine report formats, and it accepts
 * any name without refusing it. Offering it all nine would suggest a value that
 * produces a different file from the one the user asked for.
 */
const COMMAND_VALUES: Record<string, Record<string, readonly string[]>> = {
  sbom: { '--format': ['cyclonedx-json', 'spdx-json'] },
  licenses: { '--format': ['table', 'json', 'md'] },
  compliance: {
    '--frameworks': ['soc2', 'iso27001', 'pci-dss', 'nis2', 'iec62443', 'nist800-53'],
  },
  annex: {
    '--format': ['md', 'json'],
    '--frameworks': ['iec62443', 'machinery', 'cra'],
  },
};

/** Flags that take a value only for one command, where the same name is boolean elsewhere. */
const COMMAND_VALUE_FLAGS: Record<string, readonly string[]> = {
  annex: ['--json'],
};

/** Flags whose value is a path, where the shell should complete files. */
export const PATH_FLAGS = [
  '--target',
  '--output',
  '-o',
  '--sarif',
  '--summary',
  '--policy',
  '--db',
  '--rules',
  '--config',
  '--corpus',
  '--findings',
  '--report',
  '--baseline',
  '--out',
  '--scan',
  '--graph',
  '--graph-index',
  '--image',
  '--baseline',
  '--write-baseline',
  '--vex',
  '--emit-vex',
  '--sbom',
  '--store',
  '--json-output',
  '--sarif-output',
  '--gitlab-sast-output',
  '--gitlab-secrets-output',
  '--junit-xml-output',
  '--emacs-output',
  '--vim-output',
  '--text-output',
  '--csv-output',
  '--checkstyle-output',
  '--github-output',
];

export const COMMANDS: CompletionCommand[] = [
  {
    name: 'scan',
    summary: 'Run security scanners against a directory or a container image',
    flags: [
      '--tools',
      '--target',
      '--image',
      '--format',
      '--output',
      '--all',
      '--graph',
      '--no-graph',
      '--fast',
      '--validate-secrets',
      '--history',
      '--prove',
      '--prove-limit',
      '--prove-timeout',
      '--graph-index',
      '--policy',
      '--baseline',
      '--write-baseline',
      '--baseline-reason',
      '--vex',
      '--vex-product',
      '--emit-vex',
      '--fail-on-new',
      '--no-inline',
      '--autofix',
      '--dryrun',
      '--rules',
      '--config',
      '--exclude',
      '--include',
      '--severity',
      '--exclude-rule',
      '--max-target-bytes',
      '--timeout',
      '--jobs',
      '--json-output',
      '--sarif-output',
      '--gitlab-sast-output',
      '--gitlab-secrets-output',
      '--junit-xml-output',
      '--emacs-output',
      '--vim-output',
      '--text-output',
      '--csv-output',
      '--checkstyle-output',
      '--github-output',
    ],
  },
  {
    name: 'fix',
    summary: 'Apply autofix patches to the files a findings document names',
    flags: ['--findings', '--target', '--dryrun', '--format', '--output'],
  },
  {
    name: 'cost',
    summary: 'Preview a scan CPU time and token spend before it runs',
    flags: ['--target', '--diff', '--tools', '--all', '--token-price', '--format', '--output'],
  },
  {
    name: 'sbom',
    summary: 'Write a CycloneDX SBOM for the project lockfile',
    flags: ['--target', '--output', '--format'],
  },
  {
    name: 'licenses',
    summary: 'Check dependency licences against a policy',
    flags: [
      '--target',
      '--sbom',
      '--policy',
      '--format',
      '--output',
      '--include-dev',
      '--no-dev',
      '--fail-on-review',
      '--all',
    ],
  },
  {
    name: 'shield',
    summary: 'Check a prompt or read the shield metrics',
    flags: ['--check', '--metrics', '--target', '--format'],
  },
  {
    name: 'compliance',
    summary: 'Map a scan document to the controls six frameworks name',
    flags: ['--findings', '--frameworks', '--format', '--output'],
  },
  {
    name: 'annex',
    summary: 'Write the conformance annex for one run',
    flags: [
      '--findings',
      '--sbom',
      '--image-digest',
      '--image-ref',
      '--frameworks',
      '--format',
      '--output',
      '--json',
    ],
  },
  {
    name: 'iac',
    summary: 'Check Terraform, Kubernetes, Dockerfiles and CloudFormation',
    flags: ['--target', '--format', '--output', '--framework'],
  },
  {
    name: 'context',
    summary: 'Measure how exposed each deployed service is, from its manifests',
    flags: ['--target', '--format', '--output', '--findings'],
  },
  {
    name: 'ci',
    summary: 'Scan a base and a head commit, diff the findings, and gate',
    flags: [
      '--base',
      '--head',
      '--target',
      '--fail-on',
      '--scope',
      '--policy',
      '--sarif',
      '--summary',
      '--output',
      '--tools',
      '--all',
      '--graph',
      '--no-graph',
      '--rules',
      '--config',
      '--exclude',
      '--include',
      '--severity',
      '--exclude-rule',
      '--max-target-bytes',
      '--timeout',
      '--jobs',
      '--template',
    ],
  },
  {
    name: 'pre-commit',
    summary: 'Gate the staged change before a commit, against HEAD',
    flags: [
      '--target',
      '--fail-on',
      '--tools',
      '--all',
      '--graph',
      '--no-graph',
      '--rules',
      '--config',
      '--exclude',
      '--include',
      '--severity',
      '--exclude-rule',
      '--max-target-bytes',
      '--timeout',
      '--jobs',
    ],
  },
  {
    name: 'deps',
    summary: 'Offline package-vulnerability matching',
    flags: [
      '--target',
      '--db',
      '--ecosystem',
      '--from',
      '--offline',
      '--base-url',
      '--max-age-days',
      '--fail-on',
      '--format',
    ],
  },
  {
    name: 'mcp',
    summary: 'Serve the tools over MCP on stdin and stdout',
    flags: [],
  },
  {
    name: 'lsp',
    summary: 'Serve findings as editor diagnostics over LSP on stdin and stdout',
    flags: [],
  },
  {
    name: 'verify',
    summary: 'Run an executable check for one finding',
    flags: ['--finding', '--cwe', '--graph-state', '--graph-reason', '--target'],
  },
  {
    name: 'check',
    summary: 'Lint, test, list and run your own checks',
    flags: ['--json', '--target'],
  },
  {
    name: 'dashboard',
    summary: 'Start the web dashboard',
    flags: ['--port'],
  },
  {
    name: 'graph',
    summary: 'Build the code graph, then trace or classify findings',
    flags: ['--target', '--db', '--full', '--finding', '--cwe', '--findings', '--out'],
  },
  {
    name: 'benchmark',
    summary: 'Score the benchmark corpus',
    flags: ['--corpus', '--rules', '--output', '--report', '--baseline', '--only', '--jobs', '--no-graph'],
  },
  // `feeds`, `pool` and `energy` parse their own arguments and accept a flag
  // they do not know: `arniko feeds --formt json` runs as though nothing were
  // wrong. A completion cannot vouch for a flag its command will not refuse, so
  // these three are completed by name only. Giving them flags back is a change to
  // those subparsers, not to this table.
  {
    name: 'feeds',
    summary: 'Refresh and inspect the KEV, EPSS and NVD snapshot',
    flags: [],
  },
  {
    name: 'pool',
    summary: 'Publish, verify and query the threat-intelligence pool',
    flags: [],
  },
  {
    name: 'bundle',
    summary: 'Build, verify and install an air-gapped enterprise bundle',
    flags: ['--out', '--key', '--rules', '--database', '--feeds', '--secrets-pack', '--sbom', '--asset', '--created-at', '--trust', '--dest', '--force', '--no-gzip', '--json'],
  },
  {
    name: 'loop',
    summary: 'Compare two scan documents',
    flags: ['--base', '--head', '--format', '--out', '--json'],
  },
  {
    name: 'aggregate',
    summary: 'Imported runs: history, diff, trend, VEX, dashboard, API',
    flags: [
      '--store',
      '--run-id',
      '--at',
      '--vex',
      '--vex-product',
      '--json',
      '--from',
      '--to',
      '--by',
      '--out',
      '--title',
      '--port',
      '--host',
    ],
  },
  {
    name: 'energy',
    summary: 'Annotate a scan with energy domain knowledge',
    flags: [],
  },
  {
    name: 'banking',
    summary: 'Annotate a scan with banking domain knowledge',
    flags: [],
  },
  {
    name: 'rules',
    summary: 'Run every rule in a pack against its fixtures',
    flags: ['--format', '--engine', '--timeout', '--json'],
  },
  {
    name: 'policy',
    summary: 'Declarative gate over a findings document',
    // `policy check` and `policy baseline` parse their own flags; the top-level
    // parser answers an option with "unknown subcommand", so nothing belongs
    // here. The completion offers the command name and the subcommands in help.
    flags: [],
  },
  {
    name: 'completion',
    summary: 'Print the completion script for a shell',
    flags: ['--shell'],
  },
];

/** The command names, in the order the table lists them. */
export function commandNames(): string[] {
  return COMMANDS.map((command) => command.name);
}

/** Every flag the table offers for one command, plus the global ones. */
export function flagsFor(command: string): string[] {
  const entry = COMMANDS.find((candidate) => candidate.name === command);
  return [...new Set([...(entry?.flags ?? []), ...GLOBAL_FLAGS])];
}

/**
 * The values a flag completes to, when its value is a closed list.
 *
 * `--tools` reads the scanner registry rather than a copy of it: an adapter that
 * is registered is offered, and one that was removed stops being offered.
 */
export function valuesFor(flag: string, sources: CompletionSources, command?: string): string[] {
  const narrowed = command === undefined ? undefined : (COMMAND_VALUES[command] ?? {})[flag];
  if (narrowed) return [...narrowed];
  if (flag === '--tools') return sources.scanners;
  if (flag === '--format') return sources.formats;
  if (flag === '--fail-on') {
    return [...FINDING_STATES.map((state) => `${state}:critical`), ...SEVERITIES, 'none'];
  }
  return [...(FLAG_VALUES[flag] ?? [])];
}

/**
 * Every flag whose value completion can offer a list.
 *
 * The three registry-backed ones come first, then the closed lists above. The
 * generators read this, not `FLAG_VALUES` directly, so a flag whose values come
 * from a registry is completed the same way as one whose values are written here.
 */
export const VALUE_FLAGS = [
  '--tools',
  '--format',
  '--fail-on',
  '--scope',
  '--shell',
  '--graph-state',
  '--ecosystem',
  '--framework',
];

/** Flags that take a value at all, so `--flag value` is not completed as a flag. */
export function takesValue(flag: string, sources: CompletionSources, command?: string): boolean {
  if (command && COMMAND_VALUE_FLAGS[command]?.includes(flag)) return true;
  return PATH_FLAGS.includes(flag) || valuesFor(flag, sources).length > 0 || ['--base', '--head', '--check', '--finding', '--cwe', '--only', '--jobs', '--port', '-p', '--token-price', '--prove-limit', '--prove-timeout', '--from', '--max-age-days', '--base-url', '--graph-reason', '--ecosystem', '--image-digest', '--image-ref'].includes(flag);
}

function bashScript(sources: CompletionSources): string {
  const pathPattern = PATH_FLAGS.join('|');
  const valueCases = VALUE_FLAGS.map((flag) => {
    const narrowed = Object.entries(COMMAND_VALUES).filter(([, flags]) => flags[flag]);
    if (narrowed.length === 0) {
      return `        ${flag}) COMPREPLY=( $(compgen -W "${valuesFor(flag, sources).join(' ')}" -- "$cur") ); return 0 ;;`;
    }
    const branches = narrowed
      .map(([command, flags]) => `          ${command}) COMPREPLY=( $(compgen -W "${(flags[flag] as readonly string[]).join(' ')}" -- "$cur") ); return 0 ;;`)
      .join('\n');
    return [
      `        ${flag})`,
      `          case "$command" in`,
      branches,
      `            *) COMPREPLY=( $(compgen -W "${valuesFor(flag, sources).join(' ')}" -- "$cur") ); return 0 ;;`,
      `          esac`,
      `          ;;`,
    ].join('\n');
  }).join('\n');

  const commandCases = COMMANDS.map((command) => `    ${command.name}) opts="${command.flags.join(' ')}" ;;`).join('\n');

  return `# bash completion for arniko. Generated by 'arniko completion bash'.
_arniko() {
  local cur prev command opts
  COMPREPLY=()
  cur="\${COMP_WORDS[COMP_CWORD]}"
  prev="\${COMP_WORDS[COMP_CWORD-1]}"
  command="\${COMP_WORDS[1]}"

  case "$prev" in
        ${pathPattern}) compopt -o default 2>/dev/null; return 0 ;;
${valueCases}
  esac

  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "${commandNames().join(' ')} ${GLOBAL_FLAGS.join(' ')}" -- "$cur") )
    return 0
  fi

  if [ "$command" = "completion" ] && [ "$COMP_CWORD" -eq 2 ]; then
    COMPREPLY=( $(compgen -W "${SHELLS.join(' ')}" -- "$cur") )
    return 0
  fi

  opts="${GLOBAL_FLAGS.join(' ')}"
  case "$command" in
${commandCases}
  esac

  COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
  return 0
}
complete -F _arniko arniko
`;
}

function zshScript(sources: CompletionSources): string {
  const commandLines = COMMANDS.map(
    (command) => `    '${command.name}:${command.summary.replace(/'/g, '')}'`
  ).join('\n');

  const pathPattern = PATH_FLAGS.join('|');
  const valueCases = VALUE_FLAGS.map((flag) => {
    const narrowed = Object.entries(COMMAND_VALUES).filter(([, flags]) => flags[flag]);
    if (narrowed.length === 0) return `    ${flag}) compadd -- ${valuesFor(flag, sources).join(' ')}; return ;;`;
    const branches = narrowed
      .map(([command, flags]) => `        ${command}) compadd -- ${(flags[flag] as readonly string[]).join(' ')}; return ;;`)
      .join('\n');
    return [
      `    ${flag})`,
      `      case \${words[2]} in`,
      branches,
      `        *) compadd -- ${valuesFor(flag, sources).join(' ')}; return ;;`,
      `      esac`,
      `      ;;`,
    ].join('\n');
  }).join('\n');

  const commandCases = COMMANDS.map(
    (command) => `    ${command.name}) flags=(${command.flags.join(' ')} ${GLOBAL_FLAGS.join(' ')});;`
  ).join('\n');

  return `#compdef arniko
# zsh completion for arniko. Generated by 'arniko completion zsh'.
_arniko() {
  local -a commands flags
  commands=(
${commandLines}
  )

  if (( CURRENT == 2 )); then
    _describe -t commands 'arniko command' commands
    return
  fi

  if [[ \${words[2]} == completion ]] && (( CURRENT == 3 )); then
    compadd -- ${SHELLS.join(' ')}
    return
  fi

  local prev=\${words[CURRENT-1]}
  case $prev in
    ${pathPattern}) _files; return ;;
${valueCases}
  esac

  case \${words[2]} in
${commandCases}
  esac

  compadd -- $flags
}
_arniko "$@"
`;
}

function fishScript(sources: CompletionSources): string {
  const lines: string[] = [];
  for (const command of COMMANDS) {
    lines.push(
      `complete -c arniko -n '__fish_use_subcommand' -a '${command.name}' -d '${command.summary.replace(/'/g, '')}'`
    );
  }
  for (const flag of [...GLOBAL_FLAGS, '--help']) {
    const name = flag.replace(/^--?/, '');
    const short = /^-[a-zA-Z]$/.test(flag) ? ` -s ${name}` : '';
    lines.push(`complete -c arniko${short}${flag.startsWith('--') ? ` -l ${name}` : ''}`);
  }
  for (const command of COMMANDS) {
    for (const flag of command.flags) {
      const name = flag.replace(/^--?/, '');
      const short = /^-[a-zA-Z]$/.test(flag) ? ` -s ${name}` : '';
      const long = flag.startsWith('--') ? ` -l ${name}` : '';
      const values = valuesFor(flag, sources, command.name);
      const arg = PATH_FLAGS.includes(flag) ? ' -r -F' : values.length > 0 ? ` -x -a '${values.join(' ')}'` : takesValue(flag, sources, command.name) ? ' -x' : '';
      lines.push(`complete -c arniko -n '__fish_seen_subcommand_from ${command.name}'${short}${long}${arg}`);
    }
  }
  lines.push(
    `complete -c arniko -n '__fish_seen_subcommand_from completion' -a '${SHELLS.join(' ')}'`
  );
  return `# fish completion for arniko. Generated by 'arniko completion fish'.\n${lines.join('\n')}\n`;
}

/** The script for one shell. An unknown shell throws: an empty file is a silent failure. */
export function completionScript(shell: string, sources: CompletionSources): string {
  switch (shell) {
    case 'bash':
      return bashScript(sources);
    case 'zsh':
      return zshScript(sources);
    case 'fish':
      return fishScript(sources);
    default:
      throw new Error(`no completion for "${shell}"; use one of ${SHELLS.join(', ')}`);
  }
}
