/**
 * Refreshes the committed OSV advisory fixtures.
 *
 * The fixtures exist so a test can prove the matcher produces findings a real
 * advisory database supports without downloading one in CI. They are verbatim
 * `GET /v1/vulns/<id>` responses, selected by querying `POST /v1/query` for each
 * package version below, so the set is exactly what a database built from the
 * upstream per-ecosystem `all.zip` would hold for those packages.
 *
 * Run this to move the fixtures forward; it rewrites `PROVENANCE.md` with the new
 * read instant and the digest of every file.
 */

import { createHash } from 'node:crypto';
import { mkdir, readdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const OUT = process.argv[2] ?? fileURLToPath(new URL('../tests/fixtures/dependencies', import.meta.url));

/** Packages chosen so each ecosystem has one affected and one clean version. */
const PACKAGES = [
  { ecosystem: 'npm', name: 'lodash', versions: ['4.17.15', '4.17.21'] },
  { ecosystem: 'npm', name: 'minimist', versions: ['1.2.0', '1.2.8'] },
  { ecosystem: 'PyPI', name: 'requests', versions: ['2.19.0', '2.32.5'] },
  { ecosystem: 'PyPI', name: 'pyyaml', versions: ['5.1', '6.0.2'] },
  { ecosystem: 'Go', name: 'golang.org/x/text', versions: ['v0.3.0', 'v0.3.8'] },
  { ecosystem: 'crates.io', name: 'smallvec', versions: ['1.6.0', '1.13.2'] },
];

const readDate = new Date().toISOString();
const osvRoot = join(OUT, 'osv');
await rm(osvRoot, { recursive: true, force: true });

const queried = [];
const idsByEcosystem = new Map();

for (const pkg of PACKAGES) {
  for (const version of pkg.versions) {
    const response = await fetch('https://api.osv.dev/v1/query', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ package: { ecosystem: pkg.ecosystem, name: pkg.name }, version }),
    });
    if (!response.ok) throw new Error(`query ${pkg.name}@${version}: HTTP ${response.status}`);
    const json = await response.json();
    const ids = (json.vulns ?? []).map((vuln) => vuln.id).sort();
    queried.push({ ...pkg, version, ids });
    for (const id of ids) {
      const set = idsByEcosystem.get(pkg.ecosystem) ?? new Set();
      set.add(id);
      idsByEcosystem.set(pkg.ecosystem, set);
    }
  }
}

const records = new Map();
for (const ids of idsByEcosystem.values()) {
  for (const id of ids) {
    if (records.has(id)) continue;
    const url = `https://api.osv.dev/v1/vulns/${id}`;
    const response = await fetch(url);
    if (!response.ok) throw new Error(`${id}: HTTP ${response.status}`);
    const json = await response.json();
    const text = `${JSON.stringify(json, null, 2)}\n`;
    records.set(id, {
      json,
      text,
      url,
      ecosystems: [...new Set((json.affected ?? []).map((affected) => affected.package?.ecosystem))].sort(),
      sha256: createHash('sha256').update(text).digest('hex'),
      bytes: Buffer.byteLength(text),
    });
  }
}

const written = [];
for (const [id, record] of [...records].sort(([a], [b]) => a.localeCompare(b))) {
  for (const ecosystem of record.ecosystems) {
    if (!idsByEcosystem.has(ecosystem)) continue;
    const directory = join(osvRoot, ecosystem);
    await mkdir(directory, { recursive: true });
    await writeFile(join(directory, `${id}.json`), record.text);
  }
  written.push({ id, ...record, text: undefined, json: undefined });
}

const lines = [
  '# OSV advisory fixtures',
  '',
  `Read from \`api.osv.dev\` on ${readDate}. One file per advisory, verbatim as`,
  'returned by `GET /v1/vulns/<id>`; the ids were selected by querying',
  '`POST /v1/query` for each package version below, so the set is exactly what a',
  'database built from the upstream per-ecosystem `all.zip` would hold for those',
  'packages.',
  '',
  'Files are laid out per ecosystem, because each upstream archive holds only its',
  'own records: `osv/<ecosystem>/<ID>.json`. A record that covers packages in more',
  'than one ecosystem appears in each of those directories, which is what the',
  'archive would contain.',
  '',
  'Every source behind these records is redistributable with attribution: GitHub',
  'Advisory Database (CC-BY 4.0), PyPA Advisory Database (CC-BY 4.0), Go',
  'vulnerability database (CC-BY 4.0) and RustSec (CC0 1.0). None of the records',
  'comes from a Chainguard/Wolfi feed, whose terms forbid redistribution.',
  '',
  '`osv-fixtures.manifest.json` records the URL, the read instant and the SHA-256',
  'of every file. `node scripts/refresh-osv-fixtures.mjs` reproduces this set.',
  '',
  '| ecosystem | package | version | advisories |',
  '|---|---|---|---|',
  ...queried.map(
    (entry) => `| ${entry.ecosystem} | ${entry.name} | ${entry.version} | ${entry.ids.length === 0 ? '—' : entry.ids.join(', ')} |`,
  ),
  '',
];
await writeFile(join(OUT, 'PROVENANCE.md'), lines.join('\n'));
await writeFile(
  join(OUT, 'osv-fixtures.manifest.json'),
  `${JSON.stringify(
    {
      readDate,
      source: 'https://api.osv.dev',
      queried,
      records: written.map(({ id, url, ecosystems, sha256, bytes }) => ({ id, url, ecosystems, sha256, bytes })),
    },
    null,
    2,
  )}\n`,
);

const files = [];
for (const ecosystem of await readdir(osvRoot)) {
  for (const file of await readdir(join(osvRoot, ecosystem))) files.push(`${ecosystem}/${file}`);
}
console.log(`wrote ${files.length} fixture files for ${written.length} advisories to ${osvRoot}`);
console.log(`read date ${readDate}`);