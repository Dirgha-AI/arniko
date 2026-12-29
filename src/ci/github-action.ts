/**
 * The workflow snippets users paste, generated from the same options the CLI
 * takes.
 *
 * The pull request job runs `arniko ci`, which is the only command that compares
 * two commits, gates on state and severity, and writes a comment carrying the
 * coverage the run was measured against. A snippet that calls `arniko scan` with
 * `--fail-on` describes a gate that command does not have.
 */

/**
 * The release the install step pins.
 *
 * `src/ci/AGENTS.md` says the install step names a version and never a moving
 * installer. It used to run `npm i -g @dirgha/arniko` unpinned — a moving
 * `latest`, and today a package no registry serves — so the step installed
 * something else or nothing at all and the job carried on.
 *
 * What replaces it is the tarball this version was cut as, checked against the
 * sha256 that release published in its SHA256SUMS before npm sees it. The URL
 * is not written into the template: the customer sets `ARNIKO_TARBALL_URL`
 * once — the GitHub release, or the internal mirror an air-gapped estate
 * keeps — and the step fails with that instruction rather than downloading
 * whatever is at a guess.
 *
 * Bump VERSION and SHA256 together with a release. A stale pair fails the
 * install loudly instead of quietly running last year's scanner. The sha256
 * below is the prepared 0.3.1 release tarball; the published digest is recorded
 * from the tag build (SHA256SUMS) and pinned here afterwards. Regenerate it
 * with `./scripts/package.sh pins <asset>` after any rebuild.
 *
 * `v${RELEASE_VERSION}` is published; the requirement can become a default by
 * dropping the `:?` guard and letting `ARNIKO_TARBALL_URL` fall back to
 * `RELEASE_URL_EXAMPLE`. That switch is a separate change; the required
 * variable stays the honest form until then.
 */
export const RELEASE_VERSION = '0.3.1';
export const RELEASE_TARBALL = `dirgha-arniko-${RELEASE_VERSION}.tgz`;
export const RELEASE_SHA256 = '3c56d1e9b06733efcedd32ec8772032c4240e01f20c74c542c68a14dcbfcdd9a';

/** The release URL the pin above refers to. */
export const RELEASE_URL_EXAMPLE = `https://github.com/Dirgha-AI/arniko/releases/download/v${RELEASE_VERSION}`;

/** Install Arniko from the pinned tarball, checking the hash before npm sees it. */
function installStep(): string {
  return `      - name: Install Arniko ${RELEASE_VERSION}
        env:
          # ${RELEASE_URL_EXAMPLE} once the tag is published, or your own mirror.
          ARNIKO_TARBALL_URL: \${{ vars.ARNIKO_TARBALL_URL }}
          ARNIKO_TARBALL: ${RELEASE_TARBALL}
          ARNIKO_SHA256: ${RELEASE_SHA256}
        run: |
          set -euo pipefail
          : "\${ARNIKO_TARBALL_URL:?set the repository variable ARNIKO_TARBALL_URL to the URL that serves ${RELEASE_TARBALL}}"
          curl -fsSL "$ARNIKO_TARBALL_URL/$ARNIKO_TARBALL" -o "$ARNIKO_TARBALL"
          echo "$ARNIKO_SHA256  $ARNIKO_TARBALL" | sha256sum -c -
          npm install -g "./$ARNIKO_TARBALL"`;
}

/** The same install for GitLab, whose node image is the one tool the job knows it has. */
function installBeforeScript(): string {
  return `    - ': "\${ARNIKO_TARBALL_URL:?set the CI variable ARNIKO_TARBALL_URL to the URL that serves ${RELEASE_TARBALL}}"'
    - node -e 'fetch(process.env.ARNIKO_TARBALL_URL + "/" + process.env.ARNIKO_TARBALL,{redirect:"follow"}).then(async (r) => { if (!r.ok) throw new Error("download failed: HTTP " + r.status); require("fs").writeFileSync(process.env.ARNIKO_TARBALL, Buffer.from(await r.arrayBuffer())); })'
    - echo "$ARNIKO_SHA256  $ARNIKO_TARBALL" | sha256sum -c -
    - npm install -g "./$ARNIKO_TARBALL"`;
}

export interface GitHubActionOptions {
  /** Scanners to run. Omitted means the CLI's default set. */
  tools?: string[];
  /** The `--fail-on` policy for the pull request check. */
  failOn?: string;
  /** A cron expression for a scheduled full scan. */
  schedule?: string;
}

export function generateGitHubAction(options: GitHubActionOptions = {}): string {
  const failOn = options.failOn ?? 'exploitable:critical,reachable:critical';
  const tools = options.tools && options.tools.length > 0 ? ` --tools ${options.tools.join(',')}` : '';
  const schedule = options.schedule ? `\n  schedule:\n    - cron: '${options.schedule}'` : '';
  // A schedule trigger with no job that runs on it is a workflow that fires and
  // does nothing. The pull request job is skipped on `schedule`, so the trigger
  // carries its own job: a full head scan of the default branch.
  const scheduledJob = options.schedule
    ? `
  scheduled:
    if: github.event_name == 'schedule'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
${installStep()}
      - id: arniko
        run: >
          arniko ci
          --base origin/\${{ github.event.repository.default_branch }}
          --head HEAD
          --scope head
          --fail-on ${failOn}${tools}
          --sarif arniko.sarif
          --summary arniko-ci.json
          --output comment.md
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: arniko.sarif
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: arniko-ci-scheduled
          path: arniko-ci.json
`
    : '';

  return `# Arniko CI — GitHub Actions workflow template.
# Generated by \`arniko ci --template github\`. Write it to .github/workflows/arniko.yml.
# Boundary: this workflow runs \`arniko ci\` on a GitHub-hosted runner and uploads
# SARIF to code scanning. It creates no credentials and configures no hosted app;
# the pull request event supplies the base ref.
name: Arniko
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]${schedule}
permissions:
  contents: read
  security-events: write
  pull-requests: write
jobs:
  check:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
${installStep()}
      - id: arniko
        run: >
          arniko ci
          --base origin/\${{ github.base_ref }}
          --head HEAD
          --fail-on ${failOn}${tools}
          --sarif arniko.sarif
          --summary arniko-ci.json
          --output comment.md
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: arniko.sarif
      - uses: actions/github-script@v7
        if: always()
        with:
          script: |
            const fs = require('fs');
            const body = fs.readFileSync('comment.md', 'utf8');
            await github.rest.issues.createComment({
              ...context.repo,
              issue_number: context.issue.number,
              body,
            });
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: arniko-ci
          path: arniko-ci.json
${scheduledJob}`;
}

export function generateGitLabCI(options: GitHubActionOptions = {}): string {
  const failOn = options.failOn ?? 'exploitable:critical,reachable:critical';
  const tools = options.tools && options.tools.length > 0 ? ` --tools ${options.tools.join(',')}` : '';
  // GitLab reads pipeline schedules from the project, not from this file. A
  // top-level `schedule:` key here would be an unknown keyword, so the cron is
  // named in a comment and the scheduled job runs on the provider's schedule.
  const scheduleComment = options.schedule
    ? `# Schedule: create a pipeline schedule in GitLab (CI/CD > Schedules) with cron "${options.schedule}" (UTC).\n# GitLab reads schedules from the project, not from this file; the scheduled job below runs on them.\n`
    : '';
  const scheduledJob = options.schedule
    ? `
arniko-scheduled:
  stage: check
  image: node:22
  variables:
    GIT_DEPTH: "0"
    ARNIKO_TARBALL: ${RELEASE_TARBALL}
    ARNIKO_SHA256: ${RELEASE_SHA256}
  before_script:
${installBeforeScript()}
  script:
    - |
      git fetch --no-tags origin "$CI_DEFAULT_BRANCH"
      arniko ci \\
        --base origin/$CI_DEFAULT_BRANCH \\
        --head HEAD \\
        --scope head \\
        --fail-on ${failOn}${tools} \\
        --sarif arniko.sarif \\
        --summary arniko-ci.json \\
        --output comment.md
  artifacts:
    when: always
    paths:
      - arniko.sarif
      - arniko-ci.json
      - comment.md
    reports:
      sast: arniko.sarif
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
`
    : '';

  return `# Arniko CI — GitLab CI/CD pipeline template.
# Generated by \`arniko ci --template gitlab\`. Write it to .gitlab-ci.yml.
# Boundary: this pipeline runs \`arniko ci\` on a GitLab runner and writes a local
# SAST report. It creates no credentials and configures no app policy; the
# optional note step needs a token you provide.
${scheduleComment}stages: [check]
arniko:
  stage: check
  image: node:22
  variables:
    GIT_DEPTH: "0"
    ARNIKO_TARBALL: ${RELEASE_TARBALL}
    ARNIKO_SHA256: ${RELEASE_SHA256}
  before_script:
${installBeforeScript()}
  script:
    - |
      git fetch --no-tags origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
      arniko ci \\
        --base origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME \\
        --head HEAD \\
        --fail-on ${failOn}${tools} \\
        --sarif arniko.sarif \\
        --summary arniko-ci.json \\
        --output comment.md
  artifacts:
    when: always
    paths:
      - arniko.sarif
      - arniko-ci.json
      - comment.md
    reports:
      sast: arniko.sarif
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  after_script:
    - |
      curl -H "PRIVATE-TOKEN:$GITLAB_TOKEN" \\
        -X POST "$CI_API_V4_URL/projects/$CI_PROJECT_ID/merge_requests/$CI_MERGE_REQUEST_IID/notes" \\
        --data-urlencode "body@comment.md" || true
${scheduledJob}`;
}
