/**
 * CI workflow templates, rendered by `arniko ci --template <name>`.
 *
 * Each template is a public CI job definition for one provider or adapter. It
 * runs `arniko ci` with a pinned install and the policy the caller named. A
 * template creates no credentials, configures no hosted app and resolves no ref
 * beyond the checkout: the provider's runner executes it.
 *
 * The registry is the one list of names. A name is matched exactly, never by
 * prefix or case, so `github-actions` is refused with the list rather than
 * rendered as `github`.
 */

import { parseCron } from '../../operator/schedule.js';
import { parseFailOn } from '../gate.js';
import { generateGitHubAction, generateGitLabCI, type GitHubActionOptions } from '../github-action.js';
import { generateJenkinsfile } from './jenkins.js';
import { generateBitbucketPipelines } from './bitbucket.js';
import { generateBuildkitePipeline } from './buildkite.js';
import { generateCircleCIConfig } from './circleci.js';
import { generateAzurePipelines } from './azure.js';
import { generateDockerAdapter } from './docker.js';
import { generatePackageInstallAdapter } from './package-install.js';
import { generateGenericCI } from './generic.js';
import { generateScheduledWorkflow } from './schedule.js';
import { CiUsageError } from '../types.js';

export interface TemplateOptions {
  /** Scanners to run. Omitted means the CLI's default set. */
  tools?: string[];
  /** The `--fail-on` policy the template embeds. */
  failOn?: string;
  /** A five-field UTC cron expression for a scheduled run. */
  schedule?: string;
}

export interface RenderedTemplate {
  name: TemplateName;
  /** The path the template belongs at in the repository. */
  file: string;
  content: string;
}

export const TEMPLATE_NAMES = ['github', 'gitlab', 'jenkins', 'bitbucket', 'buildkite', 'circleci', 'azure', 'docker', 'package-install', 'generic', 'schedule'] as const;
export type TemplateName = (typeof TEMPLATE_NAMES)[number];

/** A template request the command cannot honour. Exits 3 like any usage error. */
export class TemplateError extends CiUsageError {
  constructor(message: string) {
    super(message);
    this.name = 'TemplateError';
  }
}

const DEFAULT_FAIL_ON = 'exploitable:critical,reachable:critical';

interface TemplateDefinition {
  file: string;
  acceptsSchedule: boolean;
  render(options: GitHubActionOptions): string;
}

const TEMPLATES: Record<TemplateName, TemplateDefinition> = {
  github: {
    file: '.github/workflows/arniko.yml',
    acceptsSchedule: true,
    render: (options) => generateGitHubAction(options),
  },
  gitlab: {
    file: '.gitlab-ci.yml',
    acceptsSchedule: true,
    render: (options) => generateGitLabCI(options),
  },
  'jenkins': {
    file: 'Jenkinsfile',
    acceptsSchedule: false,
    render: (options) => generateJenkinsfile(options),
  },
  'bitbucket': {
    file: 'bitbucket-pipelines.yml',
    acceptsSchedule: false,
    render: (options) => generateBitbucketPipelines(options),
  },
  'buildkite': {
    file: '.buildkite/pipeline.yml',
    acceptsSchedule: false,
    render: (options) => generateBuildkitePipeline(options),
  },
  'circleci': {
    file: '.circleci/config.yml',
    acceptsSchedule: false,
    render: (options) => generateCircleCIConfig(options),
  },
  'azure': {
    file: 'azure-pipelines.yml',
    acceptsSchedule: false,
    render: (options) => generateAzurePipelines(options),
  },
  'docker': {
    file: 'arniko-ci-docker.sh',
    acceptsSchedule: false,
    render: (options) => generateDockerAdapter(options),
  },
  'package-install': {
    file: 'arniko-ci-package-install.sh',
    acceptsSchedule: false,
    render: (options) => generatePackageInstallAdapter(options),
  },
  'generic': {
    file: 'arniko-ci-generic.sh',
    acceptsSchedule: false,
    render: (options) => generateGenericCI(options),
  },
  'schedule': {
    file: '.github/workflows/arniko-schedule.yml',
    acceptsSchedule: true,
    render: (options) => generateScheduledWorkflow(options),
  },
};

export function renderTemplate(name: string, options: TemplateOptions = {}): RenderedTemplate {
  if (!Object.prototype.hasOwnProperty.call(TEMPLATES, name)) {
    throw new TemplateError(`unknown CI template '${name}'; choose one of: ${TEMPLATE_NAMES.join(', ')}`);
  }
  const template = TEMPLATES[name as TemplateName];
  const failOn = options.failOn ?? DEFAULT_FAIL_ON;
  // A policy the command would refuse at run time is refused here, while the
  // author is still looking at the template, not in a pipeline a day later.
  parseFailOn(failOn);
  if (options.schedule !== undefined) {
    if (!template.acceptsSchedule) {
      throw new TemplateError(`the ${name} template has no schedule trigger`);
    }
    const parsed = parseCron(options.schedule);
    if (!parsed.ok) throw new TemplateError(`--schedule: ${parsed.message}`);
  }
  return {
    name: name as TemplateName,
    file: template.file,
    content: template.render({ ...options, failOn }),
  };
}
