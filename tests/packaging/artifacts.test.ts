/**
 * The packaging files, checked against the tree they ship from.
 *
 * Every value here is read from a file and compared with another file. A version
 * that was bumped in package.json and not in the formula is the kind of drift
 * that publishes a package saying one thing and installing another, and it
 * costs nothing to catch.
 *
 * The completion files are compared byte for byte with what the binary prints.
 * A checked-in completion that has drifted from the CLI suggests flags the parser
 * refuses.
 */

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const read = (path: string): string => readFileSync(join(repoRoot, path), 'utf8');
const manifest = JSON.parse(read('package.json')) as { version: string; engines?: { node?: string } };
const version = manifest.version;
// `>=22.13.0` in package.json is `22.13` in Debian/RPM dependency syntax: both
// compare below 22.13.0, so a distribution's 22.13.x satisfies the floor.
const nodeFloor = /^>=\s*(\d+\.\d+)(?:\.\d+)?$/.exec(manifest.engines?.node ?? '')?.[1] ?? '';

describe('the Homebrew formula', () => {
  const formula = read('packaging/homebrew/arniko.rb');

  it('names the version package.json names', () => {
    const url = /^ {2}url "(.*)"$/m.exec(formula)?.[1] ?? '';
    expect(url).toContain(`v${version}/dirgha-arniko-${version}.tgz`);
  });

  it('pins a sha256 that is a hash and not a placeholder', () => {
    const sha = /^ {2}sha256 "([0-9a-f]*)"$/m.exec(formula)?.[1] ?? '';
    expect(sha).toMatch(/^[0-9a-f]{64}$/);
    expect(sha).not.toBe('0'.repeat(64));
  });

  it('records the same sha256 in the formula and the versioned checksum file', () => {
    // Two copies of one fact: the formula Homebrew reads and the checksum a
    // downloader verifies. `scripts/package.sh pins` writes both. A release that
    // updates one and not the other would publish a hash that disagrees with the
    // file, so this fails on either half drifting.
    const checksumPath = `packaging/homebrew/dirgha-arniko-${version}.tgz.sha256`;
    const record = read(checksumPath).trim();
    const [sha, name] = record.split(/\s+/);
    expect(name).toBe(`dirgha-arniko-${version}.tgz`);
    expect(sha).toMatch(/^[0-9a-f]{64}$/);
    expect(formula).toContain(`sha256 "${sha}"`);
  });

  it('proves the install with a scan rather than a version check alone', () => {
    expect(formula).toContain('arniko scan');
    expect(formula).toContain('leak.js');
  });

  it('never lets the release pins disagree across package, action, template, formula and sidecar', () => {
    // The anti-stale guard. `package.json` is the one version every other claim
    // must name; the formula and the versioned `.sha256` sidecar are two copies
    // of one hash, written only by `scripts/package.sh pins <asset>`. An edit to
    // any one site that leaves the others behind fails here instead of
    // publishing a pair that installs loudly or not at all. This is the defect
    // the 0.2.1 pins shipped: `action.yml` still named 0.2.1 while `package.json`
    // had moved on twice.
    //
    // The workflow template is deliberately not a hash site. It ships inside the
    // tarball the hash names, so a constant in it cannot be that tarball's hash:
    // writing the hash in changes the bytes a rebuild produces. It must instead
    // take the hash from the repository/CI variable, and refuse when it is unset.
    const action = parseYaml(read('action.yml')) as {
      inputs: Record<string, { default?: string } | undefined>;
    };
    const template = read('src/ci/github-action.ts');
    const formulaSha256 = /^ {2}sha256 "([0-9a-f]*)"$/m.exec(formula)?.[1] ?? '';
    const [sidecarSha256, sidecarName] = read(`packaging/homebrew/dirgha-arniko-${version}.tgz.sha256`)
      .trim()
      .split(/\s+/);

    expect(action.inputs.version?.default).toBe(version);
    expect(formula).toContain(`v${version}/dirgha-arniko-${version}.tgz`);
    expect(sidecarName).toBe(`dirgha-arniko-${version}.tgz`);
    expect(sidecarSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(sidecarSha256).toBe(formulaSha256);
    expect(template).not.toMatch(/^const RELEASE_SHA256 = '[0-9a-f]{64}';$/m);
    expect(template).toContain('ARNIKO_SHA256:?');
  });
});

describe('the Debian and RPM metadata', () => {
  it('takes its version from the build, so it cannot drift from package.json', () => {
    expect(read('packaging/debian/control.in')).toContain('Version: @VERSION@-1');
    expect(read('packaging/debian/control.in')).toContain('Installed-Size: @INSTALLED_SIZE@');
    expect(read('packaging/rpm/arniko.spec')).toMatch(/^Version: {8}@VERSION@$/m);
  });

  it('requires the node version the package declares', () => {
    // The floor is read from `engines.node`, not copied into this test: a
    // package that declares one floor and installs on another is the defect
    // that made the deb/rpm cases pass while the graph could not start.
    expect(nodeFloor).toBe('22.13');
    expect(read('packaging/debian/control.in')).toContain(`Depends: nodejs (>= ${nodeFloor})`);
    expect(read('packaging/rpm/arniko.spec')).toContain(`Requires:       nodejs >= ${nodeFloor}`);
    expect(read('packaging/debian/control.in')).not.toContain('nodejs (>= 20)');
    expect(read('packaging/rpm/arniko.spec')).not.toContain('nodejs >= 20\n');
  });

  it('installs the completions the package builds', () => {
    const spec = read('packaging/rpm/arniko.spec');
    for (const file of ['arniko.bash', '_arniko', 'arniko.fish']) {
      expect(spec).toContain(`completions/${file}`);
    }
  });
});

describe('the checked-in completions', () => {
  for (const [shell, file] of [
    ['bash', 'packaging/completions/arniko.bash'],
    ['zsh', 'packaging/completions/_arniko'],
    ['fish', 'packaging/completions/arniko.fish'],
  ] as const) {
    it(`match what arniko completion ${shell} prints`, () => {
      const printed = spawnSync('node', [join(repoRoot, 'dist', 'cli.js'), 'completion', shell], {
        encoding: 'utf8',
        timeout: 120_000,
      });
      expect(printed.status).toBe(0);
      expect(read(file)).toBe(printed.stdout);
    }, 120_000);
  }
});

describe('the GitHub Action', () => {
  const action = parseYaml(read('action.yml')) as {
    inputs: Record<string, unknown>;
    outputs: Record<string, unknown>;
    runs: { using: string; steps: Array<{ run?: string; env?: Record<string, string> }> };
  };

  it('is a composite action with an install step and a gate step', () => {
    expect(action.runs.using).toBe('composite');
    const runs = action.runs.steps.map((step) => step.run ?? '').join('\n');
    expect(runs).toContain('npm install -g');
    expect(runs).toContain('action-run.sh');
  });

  it('has no default for the tarball URL, because a default would point at nothing', () => {
    const url = action.inputs['tarball-url'] as { default?: string } | undefined;
    expect(url).toBeDefined();
    expect(url?.default).toBeUndefined();
  });

  it('defaults the version to the package version, so the pin cannot lag the tree', () => {
    // `package.json` is the one release version. The action default is a static
    // YAML value, so this test is the guard that keeps it from naming a version
    // the tree stopped building (it last named 0.2.1 while the tree was 0.2.3).
    const versionInput = action.inputs.version as { default?: string } | undefined;
    expect(versionInput?.default).toBe(version);
  });

  it('wires every input the gate script reads to an input it declares', () => {
    const script = read('scripts/action-run.sh');
    const referenced = [...new Set([...script.matchAll(/INPUT_([A-Z_]+)/g)].map((match) => match[1] as string))];
    expect(referenced.length).toBeGreaterThan(3);

    const gate = action.runs.steps.find((step) => (step.run ?? '').includes('action-run.sh'));
    const env = gate?.env ?? {};
    const unmapped = referenced.filter((name) => !(`INPUT_${name}` in env));
    expect(unmapped).toEqual([]);

    const undeclared = Object.entries(env)
      .map(([, value]) => /inputs\.([a-z-]+)/.exec(String(value))?.[1])
      .filter((name): name is string => Boolean(name))
      .filter((name) => !(name in action.inputs));
    expect(undeclared).toEqual([]);
  });

  it('verifies the tarball before npm sees it', () => {
    const install = action.runs.steps.find((step) => (step.run ?? '').includes('npm install -g'));
    expect(install?.run).toContain('sha256sum -c -');
  });
});

describe('the pre-commit hooks', () => {
  const hooks = parseYaml(read('.pre-commit-hooks.yaml')) as Array<{
    id: string;
    entry: string;
    language: string;
    pass_filenames: boolean;
  }>;

  it('declares at least one hook, each running arniko directly', () => {
    expect(hooks.length).toBeGreaterThan(0);
    for (const hook of hooks) {
      expect(hook.entry.startsWith('arniko ')).toBe(true);
      expect(hook.language).toBe('system');
    }
  });

  it('does not let pre-commit narrow the scan to the changed files', () => {
    for (const hook of hooks) {
      expect({ id: hook.id, pass_filenames: hook.pass_filenames }).toEqual({ id: hook.id, pass_filenames: false });
    }
  });

  it('names a subcommand the CLI has', () => {
    const help = spawnSync('node', [join(repoRoot, 'dist', 'cli.js'), '--help'], { encoding: 'utf8' });
    for (const hook of hooks) {
      const command = hook.entry.split(' ')[1] as string;
      expect({ command, known: help.stdout.includes(`${command} `) }).toEqual({ command, known: true });
    }
  }, 120_000);
});

describe('the verification harness', () => {
  it('runs a case for every install path the docs describe', () => {
    const harness = read('scripts/verify-install.sh');
    for (const name of ['pins', 'npm', 'deb', 'rpm', 'brew', 'container', 'action']) {
      expect(harness).toContain(`case_${name}()`);
    }
  });

  it('fails a case that found nothing, rather than only failing on a nonzero exit', () => {
    const probe = read('packaging/verify/probe.sh');
    expect(probe).toContain('leak.js:1');
    expect(probe).toContain('FAILURES=$((FAILURES + 1))');
  });

  it('refuses a held brew port and reaps the server it started', () => {
    const harness = read('scripts/verify-install.sh');
    // A server left by an earlier run serves a deleted dist-pkg, so Homebrew
    // would validate the formula against yesterday's tarball. The refusal names
    // the port before any download.
    expect(harness).toContain('is already held; stop the process on it and rerun');
    // `exec` is what makes `$!` the python process instead of the subshell;
    // without it `kill $!` leaves the child holding the port.
    expect(harness).toContain('exec python3 -m http.server');
    expect(harness).toContain('cleanup_brew_server');
  });
});
