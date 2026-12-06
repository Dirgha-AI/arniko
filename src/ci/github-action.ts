import { releaseVersion } from '../version/release.js';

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
 * is not written into the template as a default: until the tag is published a
 * hardcoded URL would be a link to nothing, and a guessed one worse. The
 * customer sets `ARNIKO_TARBALL_URL` once — the GitHub release once the tag is
 * out, or the internal mirror an air-gapped estate keeps — and the step fails
 * with that instruction rather than downloading whatever is at a guess.
 *
 * `RELEASE_VERSION` is not a copy: it is `package.json`'s version through the
 * one reader the CLI and `/health` use, so it cannot lag the tree.
 *
 * The sha256 does not live here. This file is inside the tarball that hash
 * describes: writing the asset's hash into the asset changes the asset, so a
 * constant here can never name the bytes it ships in, and a constant that
 * claimed to would be a claim with no provenance. The install step therefore
 * requires `ARNIKO_TARBALL_SHA256`, exactly as `action.yml` takes its required
 * `sha256` input. `scripts/package.sh pins <asset>` writes the same hash beside
 * the Homebrew formula in `packaging/homebrew/dirgha-arniko-<version>.tgz.sha256`,
 * which is not packed; `tests/packaging/artifacts.test.ts` holds the version
 * sites and that formula/sidecar pair together.
 *
 * When `v${RELEASE_VERSION}` is published, the requirement becomes a default:
 * drop the `:?` guard and let `ARNIKO_TARBALL_URL` fall back to
 * `RELEASE_URL_EXAMPLE`, which is the URL that then exists. Until it does, a
 * required variable is the honest form — a default pointing at nothing is the
 * defect this template keeps being corrected for.
 */
const RELEASE_VERSION = releaseVersion();
const RELEASE_TARBALL = `dirgha-arniko-${RELEASE_VERSION}.tgz`;

/** The URL, once this release is published, the pin above refers to. */
const RELEASE_URL_EXAMPLE = `https://github.com/Dirgha-AI/arniko/releases/download/v${RELEASE_VERSION}`;

/** Install Arniko from the pinned tarball, checking the hash before npm sees it. */
function installStep(): string {
  return `      - name: Install Arniko ${RELEASE_VERSION}
        env:
          # ${RELEASE_URL_EXAMPLE} once the tag is published, or your own mirror.
          ARNIKO_TARBALL_URL: \${{ vars.ARNIKO_TARBALL_URL }}
          ARNIKO_TARBALL: ${RELEASE_TARBALL}
          ARNIKO_SHA256: \${{ vars.ARNIKO_TARBALL_SHA256 }}
        run: |
          set -euo pipefail
          : "\${ARNIKO_TARBALL_URL:?set the repository variable ARNIKO_TARBALL_URL to the URL that serves ${RELEASE_TARBALL}}"
          : "\${ARNIKO_SHA256:?set the repository variable ARNIKO_TARBALL_SHA256 to the sha256 of ${RELEASE_TARBALL} published with the release}"
          curl -fsSL "$ARNIKO_TARBALL_URL/$ARNIKO_TARBALL" -o "$ARNIKO_TARBALL"
          echo "$ARNIKO_SHA256  $ARNIKO_TARBALL" | sha256sum -c -
          npm install -g "./$ARNIKO_TARBALL"`;
}

/** The same install for GitLab, whose node image is the one tool the job knows it has. */
function installBeforeScript(): string {
  return `    - ': "\${ARNIKO_TARBALL_URL:?set the CI variable ARNIKO_TARBALL_URL to the URL that serves ${RELEASE_TARBALL}}"'
    - ': "\${ARNIKO_SHA256:?set the CI variable ARNIKO_TARBALL_SHA256 to the sha256 of ${RELEASE_TARBALL} published with the release}"'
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

  return `name: Arniko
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
`;
}

export function generateGitLabCI(options: GitHubActionOptions = {}): string {
  const failOn = options.failOn ?? 'exploitable:critical,reachable:critical';
  const tools = options.tools && options.tools.length > 0 ? ` --tools ${options.tools.join(',')}` : '';
  const schedule = options.schedule ? `schedule:\n  - cron: "${options.schedule}"\n` : '';

  return `${schedule}stages: [check]
arniko:
  stage: check
  image: node:22
  variables:
    ARNIKO_TARBALL: ${RELEASE_TARBALL}
    # ARNIKO_TARBALL_URL and ARNIKO_TARBALL_SHA256 come from the project's CI
    # variables: this file ships inside the tarball they name.
  before_script:
${installBeforeScript()}
  script:
    - |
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
`;
}
