/**
 * `arniko pool` — publish, verify, query and price the public tier.
 *
 * The commands are deliberately separate so each does one checkable thing:
 * `publish` is the only writer, `verify` is the only thing that decides whether a
 * bundle can be trusted, and `query` reads through the same projection a remote
 * consumer gets, including the projection that refuses to tell an unverifying
 * reader "not affected".
 */

import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { canonicalJson } from '../contract/canonical.js';
import { buildItem, buildProof, digestOfContent } from './build.js';
import { costSummary, measureAdmission } from './cost.js';
import { publish } from './publish.js';
import { queryBundle } from './query.js';
import type { PoolItem, PoolState } from './types.js';
import { verifyBundle } from './verify.js';

const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const RESET = '\x1b[0m';

interface PoolArgs {
  action: 'publish' | 'verify' | 'query' | 'cost' | 'sample' | 'help';
  from: string | null;
  out: string | null;
  dir: string | null;
  issuer: string;
  sequence: number;
  vulnerability: string | null;
  purl: string | null;
  state: string | null;
  limit: number | null;
  verified: boolean;
  records: number;
  json: boolean;
  trustedKeys: string[];
}

type PoolAction = 'publish' | 'verify' | 'query' | 'cost' | 'sample';
const POOL_ACTIONS: PoolAction[] = ['publish', 'verify', 'query', 'cost', 'sample'];

class PoolUsageError extends Error {}

function usageError(message: string): never {
  throw new PoolUsageError(message);
}

function requireValue(argv: string[], index: number, flag: string): string {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith('-')) usageError(`Option ${flag} needs a value.`);
  return value;
}

function requirePositiveInt(flag: string, raw: string): number {
  const value = Number(raw);
  if (!raw.trim() || !Number.isInteger(value) || value < 1) {
    usageError(`Option ${flag} needs a positive whole number, got ${raw}.`);
  }
  return value;
}

function parsePoolArgs(argv: string[]): PoolArgs {
  const args: PoolArgs = {
    action: 'help',
    from: null,
    out: null,
    dir: null,
    issuer: process.env['ARNIKO_POOL_ISSUER'] ?? 'arniko-local',
    sequence: 1,
    vulnerability: null,
    purl: null,
    state: null,
    limit: null,
    verified: false,
    records: 1000,
    json: false,
    trustedKeys: (process.env['ARNIKO_POOL_KEY'] ?? '')
      .split(',')
      .map((key) => key.trim())
      .filter(Boolean),
  };

  if (argv.length === 0 || (argv.length === 1 && argv[0] === 'help')) return args;
  if (argv.some((arg) => arg === '--help' || arg === '-h')) return args;

  let action: PoolAction | null = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (!arg.startsWith('-')) {
      if (!POOL_ACTIONS.includes(arg as PoolAction)) {
        usageError(`Unknown pool subcommand: ${arg}. Use one of: ${POOL_ACTIONS.join(', ')}.`);
      }
      if (action) usageError(`Unexpected argument: ${arg}. Pool takes one subcommand.`);
      action = arg as PoolAction;
      continue;
    }
    switch (arg) {
      case '--from':
        args.from = resolve(requireValue(argv, i, arg));
        i++;
        break;
      case '--out':
        args.out = resolve(requireValue(argv, i, arg));
        i++;
        break;
      case '--dir':
        args.dir = resolve(requireValue(argv, i, arg));
        i++;
        break;
      case '--issuer':
        args.issuer = requireValue(argv, i, arg);
        i++;
        break;
      case '--sequence':
        args.sequence = requirePositiveInt(arg, requireValue(argv, i, arg));
        i++;
        break;
      case '--cve':
      case '--vulnerability':
        args.vulnerability = requireValue(argv, i, arg);
        i++;
        break;
      case '--purl':
        args.purl = requireValue(argv, i, arg);
        i++;
        break;
      case '--state':
        args.state = requireValue(argv, i, arg);
        i++;
        break;
      case '--limit':
        args.limit = requirePositiveInt(arg, requireValue(argv, i, arg));
        i++;
        break;
      case '--verify':
        args.verified = true;
        break;
      case '--key':
        args.trustedKeys.push(requireValue(argv, i, arg).trim());
        i++;
        break;
      case '--records':
        args.records = requirePositiveInt(arg, requireValue(argv, i, arg));
        i++;
        break;
      case '--json':
        args.json = true;
        break;
      default:
        usageError(`Unknown option for arniko pool: ${arg}.`);
    }
  }
  if (!action) usageError(`Missing pool subcommand. Use one of: ${POOL_ACTIONS.join(', ')}.`);
  args.action = action;
  return args;
}

/** The signing seed, from the environment or a file, and never from a flag's value. */
function readSeed(): string {
  const fromEnv = process.env['ARNIKO_POOL_SEED'];
  if (fromEnv && fromEnv.length >= 16) return fromEnv;
  const fromFile = process.env['ARNIKO_POOL_SEED_FILE'];
  if (fromFile && existsSync(fromFile)) {
    const text = readFileSync(fromFile, 'utf8').trim();
    if (text.length >= 16) return text;
  }
  throw new Error(
    'no signing seed: set ARNIKO_POOL_SEED (16+ characters) or ARNIKO_POOL_SEED_FILE to a file holding one. The pool will not sign with an implicit key, because a default seed gives every install the same identity.'
  );
}

function poolHelp(): void {
  console.log(`
${BOLD}arniko pool${RESET} — the public, signed, proof-carrying tier of the threat-intelligence pool

${BOLD}USAGE:${RESET}
  arniko pool sample  --out <dir>                 Write three example candidates to try the flow
  arniko pool publish --from <dir|file> --out <dir> [--issuer <id>] [--sequence <n>] [--json]
  arniko pool verify  --dir <bundle> [--json]
  arniko pool query   --dir <bundle> [--cve <id>] [--purl <p>] [--state <s>] [--limit <n>] [--verify] [--json]
  arniko pool cost    [--records <n>] [--json]

${BOLD}WHAT A RECORD IS${RESET}
  One vulnerability, in one scope, in one of the contract's six states, with a
  re-runnable proof and a seal that reaches a signed bundle root. A record without
  a proof, or with a proof whose last run did not prove, is refused at publish. So
  is one whose licence does not permit redistribution.

${BOLD}SIGNING${RESET}
  ${DIM}ARNIKO_POOL_SEED          a seed of 16+ characters (never logged)
  ARNIKO_POOL_SEED_FILE     a file holding one${RESET}

${BOLD}TRUSTING A BUNDLE${RESET}
  A bundle's signature is verifiable arithmetic against any key. Whether that key is
  the issuer you meant is your decision, so pass it:
  ${DIM}--key <hex>               a key you already trust (repeatable)
  ARNIKO_POOL_KEY           the same, comma-separated${RESET}
  With no key pinned, \`verify\` exits 1 and says the signature is self-consistent but
  unattributed, and \`query --verify\` still projects every silence down to present.

${BOLD}READING${RESET}
  A query answers with the state established for the scope you asked about. Without
  --verify, a silence (not_applicable or unreachable) is projected down to present
  and marked withheld, because the only direction of error that causes harm is
  telling someone they are not affected.

${BOLD}EXIT CODES${RESET}
  0  the command succeeded and, for verify, the bundle is sound
  1  a refusal, a failed verification, or a query that found nothing to trust
  2  the command could not run
`);
}

/** Three candidates, so the flow can be tried without writing JSON by hand. */
function writeSamples(out: string): string[] {
  mkdirSync(out, { recursive: true });
  const now = '2026-11-24T09:00:00.000Z';
  const check = buildProof({
    template: 'CWE-89',
    harness: { image: 'node:24-bookworm-slim', digest: null },
    check: {
      language: 'javascript',
      files: [
        {
          path: 'check.mjs',
          content:
            "import assert from 'node:assert';\nimport { findUser } from './src/users.mjs';\n\nconst payload = \"' OR 1=1 --\";\nassert.throws(() => findUser(payload), /syntax error/, 'the injection should break the query');\nconsole.log('proof: the payload reached the query and changed it');\n",
        },
      ],
    },
    assertion: 'the payload reached the query and changed it',
    lastRun: { at: now, verdict: 'proven', container: 'node:24-bookworm-slim' },
  });

  const items: PoolItem[] = [
    buildItem({
      issuer: 'arniko-local',
      vulnerability: 'CVE-2021-44228',
      aliases: ['GHSA-jfh8-c2jp-5v3q'],
      state: 'present',
      support: { kind: 'scanner_output', ref: 'opengrep:log4j-jndi' },
      scope: { kind: 'package', purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', range: '<2.15.0', ecosystem: 'Maven' },
      severity: { cvss: { version: '3.1', score: 10, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' }, source: 'nvd' },
      evidence: [
        { kind: 'scanner_output', ref: 'opengrep:log4j-jndi', digest: digestOfContent('opengrep rule log4j-jndi') },
      ],
      proof: check,
      fetchedAt: now,
      evidenceGrade: 'registry',
      attestation: 'verified',
    }),
    buildItem({
      issuer: 'arniko-local',
      vulnerability: 'CVE-2024-3094',
      state: 'not_applicable',
      support: { kind: 'vendor_vex', ref: digestOfContent('redhat-csaf:CVE-2024-3094:5.4.2-1.el9') },
      scope: { kind: 'product', vendor: 'Red Hat', product: 'xz', version: '5.4.2-1.el9' },
      evidence: [
        {
          kind: 'csaf_document',
          ref: 'CVE-2024-3094.json',
          digest: digestOfContent('{"document":{"title":"Red Hat xz"}}'),
          issuer: { name: 'Red Hat', identity: 'https://access.redhat.com' },
          justification: 'vulnerable_code_not_in_execute_path',
        },
      ],
      proof: check,
      fetchedAt: now,
      evidenceGrade: 'vendor_signed',
      origin: 'syndicated',
      licence: { spdx: 'CC-BY-4.0', redistributable: true, notice: '© Red Hat' },
      attestation: 'verified',
    }),
    buildItem({
      issuer: 'arniko-local',
      vulnerability: 'GHSA-xxxx-yyyy-zzzz',
      state: 'exploitable',
      support: { kind: 'executable_proof' },
      scope: { kind: 'repository', commit: digestOfContent('tree-of-a-repository') },
      evidence: [
        { kind: 'proof_run', ref: 'check.mjs', digest: check.digest },
      ],
      proof: check,
      fetchedAt: now,
      evidenceGrade: 'contributed',
      attestation: 'verified',
    }),
  ];

  const names: string[] = [];
  for (const item of items) {
    const name = join(out, `${item.id}.json`);
    writeFileSync(name, `${canonicalJson(item)}\n`, 'utf8');
    names.push(name);
  }
  return names;
}

export async function handlePoolCommand(argv: string[]): Promise<number> {
  let args: PoolArgs;
  try {
    args = parsePoolArgs(argv);
  } catch (error) {
    if (!(error instanceof PoolUsageError)) throw error;
    console.error(`${RED}${error.message}${RESET}`);
    console.error(`${DIM}Run 'arniko pool --help' for usage.${RESET}`);
    return 2;
  }

  if (args.action === 'help') {
    poolHelp();
    return 0;
  }

  try {
    if (args.action === 'sample') {
      const out = args.out ?? resolve('.arniko/pool/candidates');
      const names = writeSamples(out);
      if (args.json) console.log(JSON.stringify({ out, files: names }, null, 2));
      else {
        console.log(`${BOLD}three candidates written${RESET} ${DIM}${out}${RESET}`);
        for (const name of names) console.log(`  ${name}`);
        console.log(`${DIM}next: ARNIKO_POOL_SEED=... arniko pool publish --from ${out} --out ${resolve('.arniko/pool/bundle')}${RESET}`);
      }
      return 0;
    }

    if (args.action === 'publish') {
      if (!args.from) throw new Error('publish needs --from <dir|file>');
      if (!args.out) throw new Error('publish needs --out <dir>');
      const seed = readSeed();
      const outcome = publish({ from: args.from, out: args.out, issuer: args.issuer, seed, sequence: args.sequence });
      if (args.json) {
        console.log(JSON.stringify({ bundle: outcome.bundle, dir: outcome.dir, published: outcome.published.map((item) => item.id), refused: outcome.refused, cost: outcome.cost, manifest: outcome.manifest }, null, 2));
      } else {
        console.log(`${BOLD}bundle ${outcome.bundle}${RESET} ${DIM}${outcome.dir}${RESET}`);
        console.log(`  ${outcome.published.length} record(s) published, root ${outcome.manifest.root.slice(0, 19)}…`);
        console.log(`  ${DIM}signed with key ${outcome.manifest.signature.key} — pin it with ARNIKO_POOL_KEY or --key${RESET}`);
        for (const item of outcome.published) {
          console.log(`  ${GREEN}published${RESET} ${item.id} ${DIM}${item.claim.vulnerability.id} ${item.claim.state}${RESET}`);
        }
        for (const refusal of outcome.refused) {
          console.log(`  ${RED}refused${RESET} ${refusal.source}`);
          for (const issue of refusal.issues) console.log(`    ${DIM}${issue}${RESET}`);
        }
        console.log(
          `  ${DIM}measured ${outcome.cost.cpuMs.toFixed(1)} ms CPU for ${outcome.cost.records} record(s), €${outcome.cost.eurPerRecordCompute.toFixed(8)} compute each; review assumed at €${outcome.cost.eurPerRecordReview.toFixed(2)}${RESET}`
        );
      }
      return outcome.refused.length > 0 ? 1 : 0;
    }

    if (args.action === 'verify') {
      const dir = args.dir ?? args.out;
      if (!dir) throw new Error('verify needs --dir <bundle>');
      const outcome = verifyBundle(dir, { trustedKeys: args.trustedKeys });
      if (args.json) {
        console.log(JSON.stringify(outcome, null, 2));
      } else {
        console.log(`${outcome.ok ? GREEN : RED}${outcome.ok ? 'verified' : 'NOT verified'}${RESET} ${DIM}${dir}${RESET}`);
        console.log(`  bundle ${outcome.bundle ?? '(none)'}, ${outcome.counted} item(s), root ${outcome.root?.slice(0, 19) ?? '(none)'}…`);
        const signatureLabel = !outcome.signature.ok
          ? `${RED}does not verify${RESET} ${DIM}${outcome.signature.reason ?? ''}`
          : outcome.signature.pinned
            ? `${GREEN}pinned${RESET} ${DIM}key ${outcome.signature.key?.slice(0, 16)}…`
            : `${RED}unpinned${RESET} ${DIM}key ${outcome.signature.key?.slice(0, 16)}…, which this reader does not trust`;
        console.log(`  signature ${signatureLabel}${RESET}`);
        for (const issue of outcome.issues) console.log(`  ${RED}${issue}${RESET}`);
        for (const item of outcome.items.filter((entry) => !entry.ok)) {
          console.log(`  ${RED}${item.id}${RESET}`);
          for (const issue of item.issues) console.log(`    ${DIM}${issue}${RESET}`);
        }
      }
      return outcome.ok ? 0 : 1;
    }

    if (args.action === 'query') {
      const dir = args.dir ?? args.out;
      if (!dir) throw new Error('query needs --dir <bundle>');
      const result = queryBundle(dir, {
        ...(args.vulnerability ? { vulnerability: args.vulnerability } : {}),
        ...(args.purl ? { purl: args.purl } : {}),
        ...(args.state ? { state: [args.state as PoolState] } : {}),
        ...(args.limit === null ? {} : { limit: args.limit }),
        verified: args.verified,
        trustedKeys: args.trustedKeys,
      });
      if (args.json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(`${BOLD}${result.items.length} item(s)${RESET} ${DIM}${dir}${result.truncated ? ', truncated at the cap' : ''}${RESET}`);
        if (result.note) console.log(`  ${YELLOW}${result.note}${RESET}`);
        for (const item of result.items) {
          const withheld = item.withheld ? ` ${YELLOW}(stored ${item.withheld}, projected down)${RESET}` : '';
          console.log(`  ${item.id} ${BOLD}${item.vulnerability}${RESET} ${item.state}${withheld}`);
          console.log(`    ${DIM}${item.scope.kind}: ${item.scope.purl ?? item.scope.product ?? item.scope.commit ?? 'universe'}${RESET}`);
        }
      }
      return 0;
    }

    // cost: measure admission over a bundle's own records when one is given,
    // otherwise over the sample set, so the figure is always of real work.
    const dir = args.dir ?? args.out;
    let items: PoolItem[];
    let source: string;
    if (dir && existsSync(join(dir, 'items'))) {
      const names = readdirSync(join(dir, 'items')).filter((name) => name.endsWith('.json')).sort();
      items = names.map((name) => JSON.parse(readFileSync(join(dir, 'items', name), 'utf8')) as PoolItem);
      source = dir;
    } else {
      const scratch = resolve('.arniko/pool/cost-sample');
      writeSamples(scratch);
      items = readdirSync(scratch)
        .filter((name) => name.endsWith('.json'))
        .map((name) => JSON.parse(readFileSync(join(scratch, name), 'utf8')) as PoolItem);
      source = `${scratch} (sample set)`;
    }
    const repeats = Math.max(1, Math.ceil(args.records / Math.max(items.length, 1)));
    const measurement = measureAdmission(Array.from({ length: repeats }, () => items).flat(), process.env['ARNIKO_POOL_SEED'] ?? 'measurement-seed');
    const summary = costSummary(measurement, args.records);
    if (args.json) {
      console.log(JSON.stringify({ source, measurement, summary }, null, 2));
    } else {
      console.log(`${BOLD}admission cost${RESET} ${DIM}${source}${RESET}`);
      console.log(`  measured  ${measurement.cpuMsPerRecord.toFixed(3)} ms CPU per record, €${measurement.eurPerRecordCompute.toFixed(8)} at €${measurement.eurPerVcpuHour}/vCPU-hour`);
      console.log(`  assumed   €${summary.eurPerRecordReview.toFixed(2)} per record for a human review of ${summary.basis.reviewMinutes} minutes`);
      console.log(`  ${DIM}${summary.note}${RESET}`);
    }
    return 0;
  } catch (error) {
    console.error(`${RED}arniko pool could not run: ${error instanceof Error ? error.message : String(error)}${RESET}`);
    return 2;
  }
}
