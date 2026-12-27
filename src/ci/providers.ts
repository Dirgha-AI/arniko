/**
 * CI templates for the providers beyond GitHub Actions and GitLab CI.
 *
 * Every template runs the same command — `arniko ci` against the pull request's
 * base and head — and installs Arniko the same way: the pinned tarball checked
 * against its sha256 before npm sees it, with the URL taken from a variable the
 * customer sets. A template that ran `npm i -g @dirgha/arniko` would install
 * whatever `latest` happens to be, and one that hardcoded a download URL would
 * point at a release that does not exist yet.
 */

import { RELEASE_SHA256, RELEASE_TARBALL, RELEASE_URL_EXAMPLE, RELEASE_VERSION, shellWord } from './github-action.js';
import type { GitHubActionOptions } from './github-action.js';

export const CI_PROVIDERS = ['github', 'gitlab', 'bitbucket', 'azure', 'jenkins', 'circleci'] as const;
export type CiProvider = (typeof CI_PROVIDERS)[number];

function failOnOf(options: GitHubActionOptions): string {
  return options.failOn ?? 'exploitable:critical,reachable:critical';
}

function toolsOf(options: GitHubActionOptions): string {
  return options.tools && options.tools.length > 0 ? ` --tools ${shellWord(options.tools.join(','))}` : '';
}

/** The shell install every provider's job runs, with its own variable syntax. */
function shellInstall(urlExpression: string, guard: string): string {
  return `set -euo pipefail
: "\${ARNIKO_TARBALL_URL:?${guard}}"
curl -fsSL "${urlExpression}/$ARNIKO_TARBALL" -o "$ARNIKO_TARBALL"
echo "$ARNIKO_SHA256  $ARNIKO_TARBALL" | sha256sum -c -
npm install -g "./$ARNIKO_TARBALL"`;
}

export function generateBitbucketPipelines(options: GitHubActionOptions = {}): string {
  const failOn = failOnOf(options);
  const tools = toolsOf(options);
  const install = shellInstall('$ARNIKO_TARBALL_URL', `set the repository variable ARNIKO_TARBALL_URL to the URL that serves ${RELEASE_TARBALL}`)
    .split('\n')
    .map((line) => `            ${line}`)
    .join('\n');
  return `# ${RELEASE_URL_EXAMPLE} once the tag is published, or your own mirror.
image: node:22

definitions:
  steps:
    - step: &arniko-check
        name: Arniko
        variables:
          ARNIKO_TARBALL: ${RELEASE_TARBALL}
          ARNIKO_SHA256: ${RELEASE_SHA256}
        script:
          - |
${install}
          - |
            arniko ci \\
              --base origin/$BITBUCKET_PR_DESTINATION_BRANCH \\
              --head HEAD \\
              --fail-on ${shellWord(failOn)}${tools} \\
              --sarif arniko.sarif \\
              --summary arniko-ci.json \\
              --output comment.md
        artifacts:
          paths:
            - arniko.sarif
            - arniko-ci.json
            - comment.md

pipelines:
  pull-requests:
    '**':
      - step: *arniko-check
`;
}

export function generateAzurePipelines(options: GitHubActionOptions = {}): string {
  const failOn = failOnOf(options);
  const tools = toolsOf(options);
  const install = shellInstall('$(ARNIKO_TARBALL_URL)', `set the pipeline variable ARNIKO_TARBALL_URL to the URL that serves ${RELEASE_TARBALL}`)
    .split('\n')
    .map((line) => `          ${line}`)
    .join('\n');
  return `# ${RELEASE_URL_EXAMPLE} once the tag is published, or your own mirror.
pr:
  branches:
    include: [main]

pool:
  vmImage: ubuntu-latest

variables:
  ARNIKO_TARBALL: ${RELEASE_TARBALL}
  ARNIKO_SHA256: ${RELEASE_SHA256}
  ARNIKO_TARBALL_URL: ''

steps:
  - checkout: self
    fetchDepth: 0
  - bash: |
${install}
    displayName: Install Arniko ${RELEASE_VERSION}
    env:
      ARNIKO_TARBALL_URL: $(ARNIKO_TARBALL_URL)
  - bash: |
      arniko ci \\
        --base "origin/\${SYSTEM_PULLREQUEST_TARGETBRANCH#refs/heads/}" \\
        --head HEAD \\
        --fail-on ${shellWord(failOn)}${tools} \\
        --sarif arniko.sarif \\
        --summary arniko-ci.json \\
        --output comment.md
    displayName: Arniko CI
    env:
      SYSTEM_PULLREQUEST_TARGETBRANCH: $(System.PullRequest.TargetBranch)
  - publish: $(System.DefaultWorkingDirectory)
    artifact: arniko-ci
    condition: always()
`;
}

export function generateJenkinsfile(options: GitHubActionOptions = {}): string {
  const failOn = failOnOf(options);
  const tools = toolsOf(options);
  const install = shellInstall('$ARNIKO_TARBALL_URL', `set the environment variable ARNIKO_TARBALL_URL to the URL that serves ${RELEASE_TARBALL}`)
    .split('\n')
    .map((line) => `        ${line}`)
    .join('\n');
  return `// ${RELEASE_URL_EXAMPLE} once the tag is published, or your own mirror.
pipeline {
  agent any
  environment {
    ARNIKO_TARBALL = '${RELEASE_TARBALL}'
    ARNIKO_SHA256 = '${RELEASE_SHA256}'
  }
  stages {
    stage('Checkout') {
      steps {
        checkout scm
      }
    }
    stage('Install Arniko ${RELEASE_VERSION}') {
      steps {
        sh '''
${install}
        '''
      }
    }
    stage('Arniko CI') {
      steps {
        sh '''
          arniko ci \\
            --base origin/\${CHANGE_TARGET} \\
            --head HEAD \\
            --fail-on ${shellWord(failOn)}${tools} \\
            --sarif arniko.sarif \\
            --summary arniko-ci.json \\
            --output comment.md
        '''
      }
    }
  }
  post {
    always {
      archiveArtifacts artifacts: 'arniko.sarif, arniko-ci.json, comment.md', allowEmptyArchive: true
    }
  }
}
`;
}

export function generateCircleCIConfig(options: GitHubActionOptions = {}): string {
  const failOn = failOnOf(options);
  const tools = toolsOf(options);
  const install = shellInstall('$ARNIKO_TARBALL_URL', `set the project environment variable ARNIKO_TARBALL_URL to the URL that serves ${RELEASE_TARBALL}`)
    .split('\n')
    .map((line) => `            ${line}`)
    .join('\n');
  return `# ${RELEASE_URL_EXAMPLE} once the tag is published, or your own mirror.
version: 2.1

parameters:
  base:
    type: string
    default: main

jobs:
  check:
    docker:
      - image: cimg/node:22.0
    environment:
      ARNIKO_TARBALL: ${RELEASE_TARBALL}
      ARNIKO_SHA256: ${RELEASE_SHA256}
    steps:
      - checkout
      - run:
          name: Install Arniko ${RELEASE_VERSION}
          command: |
${install}
      - run:
          name: Arniko CI
          command: |
            arniko ci \\
              --base origin/<< pipeline.parameters.base >> \\
              --head HEAD \\
              --fail-on ${shellWord(failOn)}${tools} \\
              --sarif arniko.sarif \\
              --summary arniko-ci.json \\
              --output comment.md
      - store_artifacts:
          path: arniko.sarif
      - store_artifacts:
          path: arniko-ci.json
      - store_artifacts:
          path: comment.md

workflows:
  pull-request:
    jobs:
      - check
`;
}
