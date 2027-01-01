/**
 * `arniko feeds` — fill the exploit snapshot, and say what is in it.
 *
 * Split from `arniko scan` on purpose. A scan reads the snapshot and never the
 * network, so the risk number a build produces does not depend on whether the
 * runner had egress; a refresh is a deliberate act with a recorded read date.
 */

import { existsSync, readFileSync } from 'fs';
import { resolve } from 'path';
import {
  DEFAULT_CACHE_DIR,
  EPSS_URL,
  KEV_URL,
  NVD_URL,
  feedStatuses,
  readCatalog,
  refreshFeeds,
  usable,
  type FeedId,
} from './feeds/index.js';

const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const RED = '\x1b[31m';
const YELLOW = '\x1b[33m';
const GREEN = '\x1b[32m';
const RESET = '\x1b[0m';

interface FeedsArgs {
  action: 'status' | 'refresh' | 'help';
  cacheDir: string;
  fixturesDir: string | null;
  cves: string[];
  fromScan: string | null;
  json: boolean;
  timeoutMs: number;
  nvdSpacingMs: number | null;
}

class FeedsUsageError extends Error {}

function parseSeconds(option: string, raw: string, allowZero: boolean): number {
  const value = Number(raw);
  if (raw.trim() === '' || !Number.isFinite(value) || value < 0 || (!allowZero && value === 0)) {
    const expected = allowZero ? 'a number of seconds, zero or more' : 'a positive number of seconds';
    throw new FeedsUsageError(`${option} expects ${expected}, got ${JSON.stringify(raw)}. Run \`arniko feeds --help\``);
  }
  return value;
}

function parseFeedsArgs(argv: string[]): FeedsArgs {
  const args: FeedsArgs = {
    action: 'status',
    cacheDir: process.env['ARNIKO_FEED_CACHE'] ?? DEFAULT_CACHE_DIR,
    fixturesDir: null,
    cves: [],
    fromScan: null,
    json: false,
    timeoutMs: 30_000,
    nvdSpacingMs: null,
  };
  let action: 'status' | 'refresh' | null = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? '';
    const next = argv[i + 1];
    const takeValue = (): string => {
      if (next === undefined || next.startsWith('-')) {
        throw new FeedsUsageError(`${arg} needs a value. Run \`arniko feeds --help\``);
      }
      i++;
      return next;
    };

    switch (arg) {
      case '--help':
      case '-h':
        return { ...args, action: 'help' };
      case 'status':
      case 'refresh':
        if (action !== null && action !== arg) {
          throw new FeedsUsageError(`feeds takes one action, not ${action} and ${arg}. Run \`arniko feeds --help\``);
        }
        action = arg;
        break;
      case '--cache':
        args.cacheDir = takeValue();
        break;
      case '--fixtures':
        args.fixturesDir = resolve(takeValue());
        break;
      case '--cve': {
        const cves = takeValue()
          .split(',')
          .map((cve) => cve.trim())
          .filter(Boolean);
        if (cves.length === 0) {
          throw new FeedsUsageError('--cve needs at least one CVE id. Run `arniko feeds --help`');
        }
        args.cves.push(...cves);
        break;
      }
      case '--from-scan':
        args.fromScan = resolve(takeValue());
        break;
      case '--json':
        args.json = true;
        break;
      case '--timeout':
        args.timeoutMs = parseSeconds(arg, takeValue(), false) * 1000;
        break;
      case '--nvd-spacing':
        args.nvdSpacingMs = parseSeconds(arg, takeValue(), true) * 1000;
        break;
      default:
        if (arg.startsWith('-')) {
          throw new FeedsUsageError(`unknown option ${arg}. Run \`arniko feeds --help\``);
        }
        throw new FeedsUsageError(`unknown action ${arg}; use one of: status, refresh. Run \`arniko feeds --help\``);
    }
  }
  return { ...args, action: action ?? 'status' };
}

/** Every CVE a scan document mentions, so a refresh covers what a scan will ask about. */
function cvesFromScanDocument(path: string): string[] {
  if (!existsSync(path)) throw new Error(`--from-scan names ${path}, which is not there`);
  const text = readFileSync(path, 'utf8');
  const found = new Set<string>();
  for (const match of text.matchAll(/CVE-\d{4}-\d{4,}/gi)) found.add(match[0].toUpperCase());
  return [...found];
}

function colourFor(state: string): string {
  if (state === 'current') return GREEN;
  if (state === 'stale') return YELLOW;
  return RED;
}

function printStatuses(statuses: ReturnType<typeof feedStatuses>): void {
  for (const status of statuses) {
    const read = status.read;
    const detail = read ? ` ${DIM}${read.rows} rows, digest ${read.digest.slice(0, 19)}…${RESET}` : '';
    console.log(`${colourFor(status.state)}${status.state.padEnd(11)}${RESET}${status.id.padEnd(5)} ${status.reason}${detail}`);
  }
}

function feedsHelp(): void {
  console.log(`\n${BOLD}arniko feeds${RESET} — the CISA KEV, FIRST EPSS and NVD snapshot the risk score reads

${BOLD}USAGE:${RESET}
  arniko feeds status [--cache <dir>] [--json]
  arniko feeds refresh [--cache <dir>] [--cve <list>] [--from-scan <doc>] [--fixtures <dir>]

${BOLD}WHAT IT IS FOR${RESET}
  The exploitability factor in the risk model reads CISA KEV, FIRST EPSS and NVD.
  A scan reads the snapshot below and never the network; this command is what
  fills it, and every snapshot carries the moment it was read and the date the
  feed states for its contents.

  ${DIM}KEV   ${KEV_URL}
  EPSS  ${EPSS_URL}
  NVD   ${NVD_URL}?cveId=…   (one request per CVE, so --cve or --from-scan says which)${RESET}

${BOLD}THE STATES${RESET}
  ${GREEN}current${RESET}     readable and inside its freshness window
  ${YELLOW}stale${RESET}       readable but older than the window; used, and the age is
              written into the factor's evidence
  ${RED}malformed${RESET}   the file is there but is not the feed it claims to be
  ${RED}absent${RESET}      no snapshot
  ${RED}unreachable${RESET} the refresh could not read the source

  An absent or malformed feed makes the factor ${BOLD}unknown${RESET} with the reason
  attached. It is never read as "nothing is exploited": that is a measurement, and
  it needs a snapshot that was actually read.

${BOLD}LICENCE${RESET}
  KEV is CC0. EPSS is free to read and names no licence that permits
  redistribution, so its snapshot stays in this install, under ${DEFAULT_CACHE_DIR}
  (gitignored) and is never committed or served to anyone else.

${BOLD}EXIT CODES${RESET}
  0  every requested feed is current
  1  at least one feed is absent, stale or unreadable
  2  the command could not run
`);
}

export async function handleFeedsCommand(argv: string[]): Promise<number> {
  let args: FeedsArgs;
  try {
    args = parseFeedsArgs(argv);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`${RED}arniko feeds could not run: ${message}${RESET}`);
    return 2;
  }

  if (args.action === 'help') {
    feedsHelp();
    return 0;
  }

  try {
    if (args.action === 'status') {
      const catalog = readCatalog({ dir: args.cacheDir });
      const statuses = feedStatuses(catalog);
      if (args.json) {
        console.log(JSON.stringify({ cacheDir: catalog.cacheDir, feeds: statuses }, null, 2));
      } else {
        console.log(`${BOLD}exploit feeds${RESET} ${DIM}${catalog.cacheDir}${RESET}`);
        printStatuses(statuses);
        const usableFeeds = (['kev', 'epss'] as FeedId[]).filter((feed) => usable(catalog, feed));
        if (usableFeeds.length === 0) {
          console.log(
            `${YELLOW}exploitability will be reported unknown in every scan${RESET} ${DIM}run \`arniko feeds refresh\`${RESET}`
          );
        }
      }
      return statuses.some((status) => status.id !== 'nvd' && !['current', 'stale'].includes(status.state)) ? 1 : 0;
    }

    const cves = [...args.cves, ...(args.fromScan ? cvesFromScanDocument(args.fromScan) : [])];
    const outcome = await refreshFeeds({
      dir: args.cacheDir,
      fixturesDir: args.fixturesDir ?? undefined,
      cves,
      timeoutMs: args.timeoutMs,
      ...(args.nvdSpacingMs === null ? {} : { nvdSpacingMs: args.nvdSpacingMs }),
      nvdApiKey: process.env['NVD_API_KEY'],
    });

    if (args.json) {
      console.log(JSON.stringify(outcome, null, 2));
    } else {
      console.log(`${BOLD}exploit feeds refreshed${RESET} ${DIM}${args.fixturesDir ? `from ${args.fixturesDir}` : 'over the network'}${RESET}`);
      printStatuses(feedStatuses(readCatalog({ dir: args.cacheDir })));
      if (outcome.nvdMissing.length > 0) {
        console.log(`${DIM}NVD holds no record for ${outcome.nvdMissing.join(', ')}${RESET}`);
      }
      if (outcome.failed) {
        console.log(`${RED}a feed did not end up current${RESET} ${DIM}the previous snapshot, if any, is untouched${RESET}`);
      }
    }
    return outcome.failed ? 1 : 0;
  } catch (error) {
    console.error(`${RED}arniko feeds could not run: ${error instanceof Error ? error.message : String(error)}${RESET}`);
    return 2;
  }
}
