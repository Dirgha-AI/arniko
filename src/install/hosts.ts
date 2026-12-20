/**
 * Where each agent harness keeps a skill, a rule, a permission allowlist and an
 * MCP server.
 *
 * The table is data, not behaviour: every host returns the same four kinds of
 * artifact, and the installer below merges or creates them by the same rules.
 * Paths differ because the harnesses differ, and an artifact is omitted rather
 * than approximated when a host has no surface for it — a permission entry
 * written into a file nothing reads is worse than a line saying it is absent.
 */

import { join } from 'node:path';
import { AGENT_HOSTS, HOOKS_DIR } from './types.js';
import {
  AGENT_RUNNER,
  PRE_PUSH_RUNNER,
  hookRunner,
  openCodePlugin,
  prePushShim,
} from './hooks.js';
import type { AgentHost, HookKind, PlannedArtifact } from './types.js';
import type { ReviewVerdict } from '../review/types.js';

export interface HostArtifacts {
  artifacts: PlannedArtifact[];
  warnings: string[];
}

export interface HostOptions {
  /** What `arniko review` compares against; written into the hook and the rules. */
  base: string;
  blockOn: ReviewVerdict[];
  hooks: HookKind[];
  /** The git hooks directory, absolute. Null means no repository was found. */
  gitHooksDir: string | null;
}

interface HostDefinition {
  id: AgentHost;
  label: string;
  aliases: string[];
  /** The PreToolUse-equivalent surface this host offers, for a plan line. */
  agentSurface: string | null;
  /** True when the host has no project permission allowlist to write. */
  noPermissionsSurface?: string;
  artifacts(options: HostOptions): HostArtifacts;
}

const reviewFlags = '--base <ref> --format json --output .arniko/receipts/review.json';

function skill(host: string, options: HostOptions): string {
  return `---
name: arniko-review
description: Review a change with Arniko before it is pushed, and block on the project's verdict.
---

# Arniko review

Use this skill when a change is ready to leave the working tree: a commit about
to be pushed, a pull request, or an agent edit that a project gate covers.

1. Run \`arniko review ${reviewFlags.replace('<ref>', options.base)}\`.
2. Read the receipt. Its \`verdict\` is \`pass\`, \`blocked\`,
   \`advisory_unavailable\` or \`incomplete\`.
3. This project blocks on: ${options.blockOn.map((verdict) => `\`${verdict}\``).join(', ') || 'nothing'}.
4. A finding is evidence, not a verdict: \`present\` means the text is there,
   \`reachable\` needs a recorded graph path, and \`exploitable\` needs an
   executable proof. Do not describe one as another.
5. If the review blocks, say which findings blocked it and quote the receipt.
   Do not commit or push around the hook; a person can override with
   \`ARNIKO_HOOK_OVERRIDE=1\` after reading the receipt.

Installed by \`arniko install --agent ${host}\`.
`;
}

function rules(options: HostOptions): string {
  return `# Arniko review rules

- Before pushing, run \`arniko review ${reviewFlags.replace('<ref>', options.base)}\`.
- Treat the receipt's verdict as the project's answer. Blocked or incomplete
  reviews are not "probably fine".
- A model-proposed finding is \`present\` at most. Never claim \`reachable\` or
  \`exploitable\` without the graph path or the proof record that says so.
- Do not weaken a gate, edit a receipt, or delete a hook to make a push pass.
  A person may override one run with \`ARNIKO_HOOK_OVERRIDE=1\` after reading
  the receipt, and the override is printed.
- Arniko's MCP server exposes scan and review tools. Prefer it over re-running a
  scanner by hand.

Installed by \`arniko install\`.
`;
}

function claude(options: HostOptions): HostArtifacts {
  const agentHook = options.hooks.includes('agent');
  return {
    warnings: [],
    artifacts: [
      {
        path: '.claude/skills/arniko-review/SKILL.md',
        kind: 'skill',
        name: 'skill:arniko-review',
        format: 'text',
        content: skill('claude-code', options),
      },
      {
        path: '.claude/rules/arniko.md',
        kind: 'rules',
        name: 'rules:arniko',
        format: 'text',
        content: rules(options),
      },
      {
        path: '.mcp.json',
        kind: 'mcp',
        name: 'mcp:arniko',
        format: 'json',
        patch: { mcpServers: { arniko: { command: 'arniko', args: ['mcp'] } } },
      },
      {
        path: '.claude/settings.json',
        kind: 'permissions',
        name: 'permissions:arniko',
        format: 'json',
        patch: {
          permissions: {
            allow: ['Bash(arniko review:*)', 'Bash(arniko scan:*)', 'Bash(arniko mcp:*)'],
          },
          ...(agentHook
            ? {
                hooks: {
                  PreToolUse: [
                    {
                      matcher: 'Edit|Write|MultiEdit',
                      hooks: [{ type: 'command', command: `node ${AGENT_RUNNER}` }],
                    },
                  ],
                },
              }
            : {}),
        },
      },
    ],
  };
}

function codex(options: HostOptions): HostArtifacts {
  const agentHook = options.hooks.includes('agent');
  return {
    warnings: [
      'codex has no project permission allowlist; its rules file names the commands instead of granting them.',
    ],
    artifacts: [
      {
        path: '.codex/skills/arniko-review/SKILL.md',
        kind: 'skill',
        name: 'skill:arniko-review',
        format: 'text',
        content: skill('codex', options),
      },
      {
        path: 'AGENTS.md',
        kind: 'rules',
        name: 'rules:arniko',
        format: 'text',
        content: rules(options),
      },
      {
        path: '.codex/config.toml',
        kind: 'mcp',
        name: 'mcp:arniko',
        format: 'toml',
        patch: {
          mcp_servers: { arniko: { command: 'arniko', args: ['mcp'] } },
          ...(agentHook ? { notify: ['node', AGENT_RUNNER] } : {}),
        },
      },
    ],
  };
}

function cursor(options: HostOptions): HostArtifacts {
  return {
    warnings: [],
    artifacts: [
      {
        path: '.cursor/skills/arniko-review/SKILL.md',
        kind: 'skill',
        name: 'skill:arniko-review',
        format: 'text',
        content: skill('cursor', options),
      },
      {
        path: '.cursor/rules/arniko.mdc',
        kind: 'rules',
        name: 'rules:arniko',
        format: 'text',
        content: `---
description: Arniko review rules
globs: ["**/*"]
alwaysApply: false
---

${rules(options)}`,
      },
      {
        path: '.cursor/mcp.json',
        kind: 'mcp',
        name: 'mcp:arniko',
        format: 'json',
        patch: { mcpServers: { arniko: { command: 'arniko', args: ['mcp'] } } },
      },
      {
        path: '.cursor/cli.json',
        kind: 'permissions',
        name: 'permissions:arniko',
        format: 'json',
        patch: {
          permissions: { allow: ['Shell(arniko review)', 'Shell(arniko scan)', 'Shell(arniko mcp)'] },
        },
      },
      ...(options.hooks.includes('agent')
        ? [
            {
              path: '.cursor/hooks.json',
              kind: 'hook' as const,
              name: 'hook:cursor-beforeShellExecution',
              format: 'json' as const,
              patch: {
                version: 1,
                hooks: {
                  beforeShellExecution: [{ command: `node ${AGENT_RUNNER}` }],
                },
              },
            },
          ]
        : []),
    ],
  };
}

function opencode(options: HostOptions): HostArtifacts {
  const agentHook = options.hooks.includes('agent');
  return {
    warnings: [],
    artifacts: [
      {
        path: '.opencode/skills/arniko-review/SKILL.md',
        kind: 'skill',
        name: 'skill:arniko-review',
        format: 'text',
        content: skill('opencode', options),
      },
      {
        path: 'AGENTS.md',
        kind: 'rules',
        name: 'rules:arniko',
        format: 'text',
        content: rules(options),
      },
      {
        path: 'opencode.json',
        kind: 'permissions',
        name: 'permissions:arniko',
        format: 'json',
        patch: {
          permission: {
            bash: {
              'arniko review*': 'allow',
              'arniko scan*': 'allow',
            },
          },
        },
      },
      {
        path: 'opencode.json',
        kind: 'mcp',
        name: 'mcp:arniko',
        format: 'json',
        patch: {
          mcp: {
            arniko: { type: 'local', command: ['arniko', 'mcp'], enabled: true },
          },
        },
      },
      ...(agentHook
        ? [
            {
              path: '.opencode/plugin/arniko.ts',
              kind: 'hook' as const,
              name: 'hook:opencode-plugin',
              format: 'text' as const,
              content: openCodePlugin(),
            },
          ]
        : []),
    ],
  };
}

const HOSTS: Record<AgentHost, HostDefinition> = {
  'claude-code': {
    id: 'claude-code',
    label: 'Claude Code',
    aliases: ['claude', 'claude-code'],
    agentSurface: 'PreToolUse',
    artifacts: claude,
  },
  codex: {
    id: 'codex',
    label: 'Codex',
    aliases: ['codex', 'openai-codex'],
    agentSurface: 'notify (Codex has no PreToolUse surface)',
    noPermissionsSurface: 'codex has no project permission allowlist',
    artifacts: codex,
  },
  cursor: {
    id: 'cursor',
    label: 'Cursor',
    aliases: ['cursor'],
    agentSurface: 'beforeShellExecution',
    artifacts: cursor,
  },
  opencode: {
    id: 'opencode',
    label: 'OpenCode',
    aliases: ['opencode', 'open-code'],
    agentSurface: 'plugin tool.execute.before',
    artifacts: opencode,
  },
};

/** Resolve a name a user typed, or null when no host has that alias. */
export function resolveHost(name: string): AgentHost | null {
  const wanted = name.trim().toLowerCase();
  for (const host of Object.values(HOSTS)) {
    if (host.aliases.includes(wanted)) return host.id;
  }
  return null;
}

export function hostLabel(host: AgentHost): string {
  return HOSTS[host].label;
}

export function hostAgentSurface(host: AgentHost): string | null {
  return HOSTS[host].agentSurface;
}

/**
 * Every artifact an install wants, including the opt-in hooks.
 *
 * The pre-push artifacts exist only when the caller asked for them, and the
 * agent runner is written once per project no matter how many hosts register it.
 */
export function hostArtifacts(host: AgentHost, options: HostOptions): HostArtifacts {
  const definition = HOSTS[host];
  const built = definition.artifacts(options);
  const artifacts = [...built.artifacts];
  const warnings = [...built.warnings];

  if (options.hooks.includes('pre-push')) {
    if (options.gitHooksDir === null) {
      warnings.push('no git repository was found; the pre-push hook was not planned');
    } else {
      artifacts.push({
        path: `${HOOKS_DIR}/pre-push.mjs`,
        kind: 'hook',
        name: 'hook:pre-push-runner',
        format: 'text',
        content: hookRunner('pre-push', options.blockOn, options.base),
        executable: true,
      });
      artifacts.push({
        path: join(options.gitHooksDir, 'pre-push'),
        kind: 'hook',
        name: 'hook:pre-push-shim',
        format: 'text',
        content: prePushShim(),
        executable: true,
      });
    }
  }

  if (options.hooks.includes('agent')) {
    artifacts.push({
      path: AGENT_RUNNER,
      kind: 'hook',
      name: 'hook:agent-runner',
      format: 'text',
      content: hookRunner('agent', options.blockOn, options.base),
      executable: true,
    });
    if (definition.agentSurface === null) {
      warnings.push(`${definition.label} has no PreToolUse surface; the agent hook was not registered`);
    }
  }

  // A host that registers the runner outside `.arniko` repeats one path list;
  // naming the runner here keeps a reader from wondering whether it exists.
  return { artifacts, warnings };
}

/** The host names a help line prints. */
export const HOST_NAMES = AGENT_HOSTS;

/** The pre-push runner path, re-exported so the CLI can name it in a report. */
export { PRE_PUSH_RUNNER };
