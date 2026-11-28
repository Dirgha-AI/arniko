/**
 * Writes the testbed manifest: what the image contains, at which pinned
 * versions, and the date each vulnerability database was built.
 *
 * Run at image build time and by scripts/testbed-refresh-dbs.sh, so the manifest
 * in a refreshed volume describes the data that volume actually holds.
 *
 *   node scripts/testbed-manifest.mjs [--out /var/lib/arniko/db/testbed.json]
 *
 * Every claim here is checked against reality by tests/e2e/toolchain.test.ts,
 * which runs each binary and compares the version it reports with the pin.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));

function argument(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index === -1) return fallback;
  return process.argv[index + 1] ?? fallback;
}

const versionsPath =
  argument('--versions', process.env.ARNIKO_TESTBED_VERSIONS ?? join(root, 'docker/testbed/versions.env'));
const outPath = argument('--out', process.env.ARNIKO_TESTBED_MANIFEST ?? '/var/lib/arniko/db/testbed.json');

const LLM_SCANNERS = process.env.ARNIKO_TESTBED_WITH_LLM_SCANNERS !== '0';

const pins = {};
for (const raw of readFileSync(versionsPath, 'utf8').split('\n')) {
  const line = raw.trim();
  if (!line || line.startsWith('#')) continue;
  const match = /^([A-Z0-9_]+)=(.*)$/.exec(line);
  if (match) pins[match[1]] = match[2];
}

/**
 * The version a binary reports, or null when it cannot be run.
 *
 * Both streams are read: some tools print their version to stderr (bearer does),
 * and a probe that only looks at stdout records nothing for them.
 */
function reported(command, args = ['--version']) {
  const result = spawnSync(command, args, { encoding: 'utf8', timeout: 60_000 });
  const output = `${result.stdout ?? ''}${result.stderr ?? ''}`;
  const match = /\d+\.\d+(?:\.\d+)?/.exec(output);
  return match ? match[0] : output.trim().split('\n')[0] || null;
}

function isoDate(value) {
  if (!value) return null;
  const date = typeof value === 'number' ? new Date(value) : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function trivyDatabase() {
  const cache = process.env.TRIVY_CACHE_DIR ?? '/var/lib/arniko/db/trivy';
  const metadataPath = join(cache, 'db', 'metadata.json');
  if (!existsSync(metadataPath)) {
    return { baked: false, path: cache, updated_at: null, reason: 'no trivy database at ' + metadataPath };
  }
  const metadata = JSON.parse(readFileSync(metadataPath, 'utf8'));
  return {
    baked: true,
    path: cache,
    // Trivy's own metadata: when the vulnerability database snapshot was built
    // upstream, and when this image downloaded it.
    updated_at: isoDate(metadata.UpdatedAt),
    downloaded_at: isoDate(metadata.DownloadedAt),
    next_update: isoDate(metadata.NextUpdate),
    version: metadata.Version ?? null,
    source: 'ghcr.io/aquasecurity/trivy-db',
    refresh: 'trivy filesystem --download-db-only --cache-dir "$TRIVY_CACHE_DIR"',
  };
}

function grypeDatabase() {
  const cache = process.env.GRYPE_DB_CACHE_DIR ?? '/var/lib/arniko/db/grype';
  // Grype stores the database under a schema version directory (`6/`,
  // `7/`, …), so the path is found rather than assumed.
  const databasePath = (() => {
    for (const entry of readdirSync(cache, { withFileTypes: true, recursive: false })) {
      if (!entry.isDirectory()) continue;
      const candidate = join(cache, entry.name, 'vulnerability.db');
      if (existsSync(candidate)) return candidate;
    }
    return join(cache, 'db', 'vulnerability.db');
  })();
  if (!existsSync(databasePath)) {
    return { baked: false, path: cache, updated_at: null, reason: 'no grype database at ' + databasePath };
  }
  let builtAt = null;
  try {
    // `grype db status` prints the build date of the database it would use.
    const status = execFileSync('grype', ['db', 'status'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 60_000,
    });
    const match = /(?:built|built at)\s*[:=]\s*(.+)/i.exec(status);
    builtAt = match ? isoDate(match[1].trim()) : null;
  } catch {
    builtAt = null;
  }
  return {
    baked: true,
    path: cache,
    updated_at: builtAt ?? isoDate(statSync(databasePath).mtime),
    updated_at_source: builtAt ? 'grype db status' : 'vulnerability.db mtime',
    source: 'anchore/grype-db',
    refresh: 'grype db update',
  };
}

const tools = [
  { name: 'bandit', command: ['bandit', ['--version']], pin: pins.BANDIT_VERSION, install: 'pypi', license: 'Apache-2.0' },
  { name: 'checkov', command: ['checkov', ['--version']], pin: pins.CHECKOV_VERSION, install: 'pypi', license: 'Apache-2.0' },
  { name: 'trivy', command: ['trivy', ['--version']], pin: pins.TRIVY_VERSION, install: 'release-binary', license: 'Apache-2.0' },
  { name: 'grype', command: ['grype', ['--version']], pin: pins.GRYPE_VERSION, install: 'release-binary', license: 'Apache-2.0' },
  { name: 'trufflehog', command: ['trufflehog', ['--version']], pin: pins.TRUFFLEHOG_VERSION, install: 'release-binary', license: 'AGPL-3.0' },
  { name: 'promptfoo', command: ['promptfoo', ['--version']], pin: pins.PROMPTFOO_VERSION, install: 'npm', license: 'MIT' },
  { name: 'opengrep', command: ['opengrep', ['--version']], pin: pins.OPENGREP_VERSION, install: 'release-binary', license: 'LGPL-2.1' },
  { name: 'betterleaks', command: ['betterleaks', ['version']], pin: pins.BETTERLEAKS_VERSION, install: 'release-binary', license: 'MIT' },
  { name: 'bearer', command: ['bearer', ['version']], pin: pins.BEARER_VERSION, install: 'release-binary', license: 'Elastic-2.0' },
  { name: 'garak', command: ['garak', ['--version']], pin: pins.GARAK_VERSION, install: 'pypi', license: 'Apache-2.0' },
  { name: 'deepteam', command: ['deepteam', ['--version']], pin: pins.DEEPTEAM_VERSION, install: 'pypi', license: 'Apache-2.0' },
  {
    name: 'llm-guard',
    // llm-guard 0.3.x installs no console script: its HTTP API ships as a
    // separate project, and the adapter talks to that API. What is installed
    // here is the detector library itself, so its version is read from the
    // package metadata rather than from a binary that does not exist.
    command: [
      '/opt/arniko/llm-guard/bin/python',
      ['-c', 'import importlib.metadata as m; print(m.version("llm-guard"))'],
    ],
    pin: pins.LLM_GUARD_VERSION,
    install: 'pypi (library; the HTTP API ships separately)',
    license: 'MIT',
  },
  {
    name: 'owasp-dependency-check',
    command: ['dependency-check', ['--version']],
    pin: pins.DEPENDENCY_CHECK_VERSION,
    install: 'release-zip + JRE',
    license: 'Apache-2.0',
  },
]
  // A slim build does not install the model-backed scanners, so it does not
  // claim them: the manifest records what is in the image, and the suite checks
  // itself against that.
  .filter(({ name }) => LLM_SCANNERS || !['garak', 'deepteam', 'llm-guard'].includes(name))
  .map(({ name, command, pin, install, license }) => ({
  name,
  binary: command[0],
  version_args: command[1],
  pin: pin ?? null,
  install,
  license,
  reported: reported(command[0], command[1]),
}));

const manifest = {
  schema: 1,
  image: 'arniko-testbed',
  built_at: new Date().toISOString(),
  // What the build was asked for. A slim testbed (WITH_LLM_SCANNERS=0 or
  // WITH_DATABASES=0) says so here, and the suite checks itself against it
  // rather than failing on tools the build deliberately left out.
  build: {
    llm_scanners: LLM_SCANNERS,
    databases: process.env.ARNIKO_TESTBED_WITH_DATABASES !== '0',
  },
  node: { pin: pins.NODE_VERSION ?? null, reported: process.version },
  pnpm: { pin: pins.PNPM_VERSION ?? null, reported: reported('pnpm', ['--version']) },
  versions_file: versionsPath,
  tools,
  databases: {
    trivy: trivyDatabase(),
    grype: grypeDatabase(),
    'owasp-dependency-check': {
      baked: false,
      path: process.env.DC_DATA_DIRECTORY ?? '/var/lib/arniko/db/dependency-check',
      updated_at: null,
      reason:
        'NVD data needs an NVD API key and a keyed sync; it is not redistributable inside an image build, so the volume refresh path populates it',
      refresh:
        'NVD_API_KEY=… dependency-check --update-only --data /var/lib/arniko/db/dependency-check',
    },
  },
  refresh: {
    script: 'scripts/testbed-refresh-dbs.sh',
    volume: 'arniko-testbed-db:/var/lib/arniko/db',
    environment: [
      'TRIVY_CACHE_DIR=/var/lib/arniko/db/trivy',
      'GRYPE_DB_CACHE_DIR=/var/lib/arniko/db/grype',
      'TRIVY_SKIP_DB_UPDATE=true',
      'GRYPE_DB_AUTO_UPDATE=false',
    ],
  },
  excluded: {
    codeql: 'proprietary licence; cannot be redistributed',
    snyk: 'commercial; needs an account and API token',
    socket: 'commercial; the adapter talks to their API',
    falco: 'daemon that needs kernel instrumentation (eBPF/module)',
  },
};

mkdirSync(dirname(resolve(outPath)), { recursive: true });
writeFileSync(outPath, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`wrote ${outPath}`);
for (const tool of tools) {
  console.log(`  ${tool.name}: pinned ${tool.pin}, reports ${tool.reported ?? 'nothing'}`);
}
console.log(`  trivy db: ${manifest.databases.trivy.updated_at ?? 'absent'}`);
console.log(`  grype db: ${manifest.databases.grype.updated_at ?? 'absent'}`);
