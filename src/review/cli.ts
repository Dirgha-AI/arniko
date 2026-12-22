/**
 * `arniko review` — the pre-push review.
 *
 * The command owns argument parsing, exit codes and file writes. The loop lives
 * in `run.ts`, so this file can be read as the answer to "what does the verb
 * do?" rather than "how does a review work?".
 *
 * stdout carries one document: the receipt in the selected format. Progress,
 * the verdict sentence and the coverage note go to stderr. `--output`,
 * `--brief` and `--sarif` write the same facts to files a push gate or an
 * auditor reads later.
 *
 * Exit codes: 0 pass, 1 blocked, 2 advisory review unavailable or a usage
 * error, 3 incomplete. A run with `--reviewer none` is always 2: it wrote a
 * deterministic receipt and it never says the change passed.
 */

import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { isGitRepository } from '../ci/git.js';
import { openScanGraph } from '../graph/scan.js';
import { scanTree } from '../ci/scan.js';
import type { GraphMode } from '../graph/scan.js';
import { ReviewUsageError, createReviewer, parseReviewerSpec, type Reviewer } from './reviewer.js';
import {
  receiptJson,
  receiptSarif,
  renderReceiptMarkdown,
} from './receipt.js';
import { runReview, type ReviewGraph, type ReviewScan } from './run.js';
import { chatCompletionsTransport } from './transport.js';

/** The scanners a review runs with no --tools. Kept small: a review is not a full suite. */
const DEFAULT_REVIEW_TOOLS = ['opengrep', 'arniko-secrets', 'trivy', 'arniko-iac'];

const FLAGS = new Set([
  'base',
  'b',
  'head',
  'all',
  'reviewer',
  'target',
  'output',
  'o',
  'brief',
  'sarif',
  'format',
  'max-units',
  'previous',
  'tools',
  'no-graph',
  'graph',
  'offline',
  'osv-cache',
  'help',
  'h',
]);

/** Flags that never take the next argument, so `--offline .` does not eat `.`. */
const BOOLEAN_FLAGS = new Set(['all', 'no-graph', 'graph', 'offline', 'help', 'h']);

interface Parsed {
  flags: Record<string, string | boolean>;
  positional: string[];
  unknown: string[];
}

function parse(argv: string[]): Parsed {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  const unknown: string[] = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg) continue;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const key = eq > 0 ? arg.slice(2, eq) : arg.slice(2);
      if (!FLAGS.has(key)) {
        unknown.push(arg);
        continue;
      }
      if (eq > 0) {
        flags[key] = arg.slice(eq + 1);
        continue;
      }
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
      const next = argv[index + 1];
      if (next && !next.startsWith('-')) {
        flags[key] = next;
        index += 1;
      } else {
        flags[key] = true;
      }
      continue;
    }
    if (arg.startsWith('-') && arg.length > 1) {
      const key = arg.slice(1);
      if (!FLAGS.has(key)) {
        unknown.push(arg);
        continue;
      }
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
      const next = argv[index + 1];
      if (next && !next.startsWith('-')) {
        flags[key] = next;
        index += 1;
      } else {
        flags[key] = true;
      }
      continue;
    }
    positional.push(arg);
  }
  return { flags, positional, unknown };
}

function text(flags: Parsed['flags'], key: string): string | null {
  const value = flags[key];
  return typeof value === 'string' ? value : null;
}

const USAGE = `arniko review — review a change before it is pushed

USAGE
  arniko review --base <ref> [--head <ref>] [options]
  arniko review --all [options]

  --base <ref>        What the change is against, e.g. origin/main or HEAD~1
  --head <ref>        The change (default: HEAD)
  --all               Review every file in the head tree; no base is needed
  --target <dir>      The repository (default: the working directory)
  --reviewer <spec>   none (default) or provider:<model>. A provider reads
                      ARNIKO_REVIEW_BASE_URL (required) and
                      ARNIKO_REVIEW_API_KEY (optional), and speaks the
                      OpenAI-compatible chat-completions API
  --tools <list>      Comma-separated scanners (default: ${DEFAULT_REVIEW_TOOLS.join(',')})
  --graph, --no-graph Analyse reachability with the code graph (default: on)
  --offline           Never open a socket: answer the OSV pass from cache, and
                      report a cache miss as unchecked rather than clean
  --osv-cache <dir>   Where OSV answers are cached (default: ARNIKO_OSV_CACHE,
                      then $XDG_CACHE_HOME/arniko/osv, then ~/.cache/arniko/osv)
  --format <type>     md (default) or json; stdout carries one document
  --output, -o <file> Also write the sealed receipt as JSON to this file
  --brief <file>      Also write the brief(s) the reviewer read
  --sarif <file>      Also write the head scan as SARIF through src/exporters
  --max-units <n>     Review at most n files (default: 40); the rest are named
  --previous <digest> The receipt digest this one follows, for the chain
  --help, -h          This text

WHAT THIS COMMAND WILL NOT DO
  A model finding is present at most. reachable needs a path the graph recorded,
  and exploitable needs an executable proof; this command creates neither. With
  --reviewer none the receipt says "advisory review unavailable" and the exit
  code is 2, whatever the scanners found.

EXIT CODES
  0  pass
  1  blocked (a proven route, or a confirmed finding at high or above)
  2  advisory review unavailable, or this command could not run
  3  incomplete (a unit was not opened, or a scanner did not complete)
`;

class ParsedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ParsedError';
  }
}

function numberFlag(value: string | null, name: string): number | undefined {
  if (value === null) return undefined;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) throw new ParsedError(`--${name} expects a positive integer`);
  return parsed;
}

/**
 * The reviewer a spec names, with the provider transport wired from the
 * environment.
 *
 * A provider spec without a base URL is a usage error, never a fall back to
 * `none`: a run that asked for a model and got a deterministic receipt would
 * report the wrong thing. The key is optional because a local endpoint may not
 * want one; it is read here and travels only in the transport's header.
 */
function reviewerFor(spec: string): Reviewer {
  const parsedSpec = parseReviewerSpec(spec);
  if (parsedSpec.kind === 'none') return createReviewer(spec);
  const baseUrl = process.env.ARNIKO_REVIEW_BASE_URL?.trim() ?? '';
  if (baseUrl === '') {
    throw new ReviewUsageError(
      `--reviewer ${spec} needs ARNIKO_REVIEW_BASE_URL, the OpenAI-compatible API root (e.g. https://api.openai.com/v1)`,
    );
  }
  const apiKey = process.env.ARNIKO_REVIEW_API_KEY?.trim();
  return createReviewer(spec, {
    transport: chatCompletionsTransport({ baseUrl, ...(apiKey ? { apiKey } : {}) }),
  });
}

/** The real command. Exported so `src/cli.ts` needs one dispatch line. */
export async function handleReviewCommand(argv: string[]): Promise<number> {
  const parsed = parse(argv);
  if (parsed.flags.help || parsed.flags.h) {
    writeFileSync(1, USAGE);
    return 0;
  }
  if (parsed.unknown.length > 0) {
    for (const flag of parsed.unknown) console.error(`Unknown option: ${flag}`);
    console.error('Run "arniko review --help" for the options this command accepts.');
    return 2;
  }
  if (parsed.positional.length > 0) {
    console.error(`arniko review takes no positional arguments; got ${parsed.positional.join(' ')}`);
    return 2;
  }

  try {
    const repo = resolve(text(parsed.flags, 'target') ?? '.');
    if (!isGitRepository(repo)) {
      throw new ParsedError(`${repo} is not a git repository; run this from the repository or pass --target`);
    }

    const all = parsed.flags.all === true;
    const base = text(parsed.flags, 'base') ?? text(parsed.flags, 'b');
    if (!all && base === null) {
      throw new ParsedError('arniko review needs --base <ref> (what the change is against) or --all');
    }
    if (all && base !== null) {
      throw new ParsedError('--all and --base name two different review scopes; give one');
    }

    const reviewerSpec = text(parsed.flags, 'reviewer') ?? 'none';
    const reviewer = reviewerFor(reviewerSpec);

    const graphMode: GraphMode =
      parsed.flags['no-graph'] === true ? 'off' : parsed.flags.graph === true ? 'on' : 'auto';
    const tools = (text(parsed.flags, 'tools') ?? DEFAULT_REVIEW_TOOLS.join(','))
      .split(',')
      .map((tool) => tool.trim())
      .filter(Boolean);

    const scan: ReviewScan = async ({ target, scanId }) => {
      const result = await scanTree({ target, tools, graph: graphMode, scanId, rules: [] });
      return { document: result.document };
    };
    const graph = (target: string): ReviewGraph | null => openScanGraph({ target, mode: graphMode });

    const format = (text(parsed.flags, 'format') ?? 'md').toLowerCase();
    if (format !== 'md' && format !== 'json') {
      throw new ParsedError(`--format ${format} is not one this command writes; use md or json`);
    }
    const maxUnits = numberFlag(text(parsed.flags, 'max-units'), 'max-units');

    const offline = parsed.flags.offline === true;
    const cacheFlag = text(parsed.flags, 'osv-cache');
    const dependencyOptions = {
      ...(offline ? { offline: true } : {}),
      ...(cacheFlag ? { cacheDir: resolve(cacheFlag) } : {}),
    };

    const run = await runReview({
      repo,
      base,
      head: text(parsed.flags, 'head') ?? 'HEAD',
      all,
      reviewer,
      scan,
      graph,
      dependencyOptions,
      ...(maxUnits ? { maxUnits } : {}),
      ...(text(parsed.flags, 'previous') ? { previousReceipt: text(parsed.flags, 'previous') } : {}),
    });

    const output = text(parsed.flags, 'output') ?? text(parsed.flags, 'o');
    if (output) writeFileSync(resolve(output), receiptJson(run.receipt));
    const briefFile = text(parsed.flags, 'brief');
    if (briefFile) {
      writeFileSync(resolve(briefFile), run.briefs.map((brief) => brief.text).join('\n\n'));
    }
    const sarifFile = text(parsed.flags, 'sarif');
    if (sarifFile && run.document) writeFileSync(resolve(sarifFile), receiptSarif(run.document));

    const body = format === 'json' ? receiptJson(run.receipt) : renderReceiptMarkdown(run.receipt);
    writeFileSync(1, body);

    console.error(
      `${run.receipt.verdict}: ${run.receipt.findings.length} finding(s), ${run.receipt.refuted.length} refuted, ${run.receipt.review.unitsUnreviewed} unit(s) unreviewed`,
    );
    console.error(
      `dependencies/osv: ${run.dependencies.status} · ${run.dependencies.answered}/${run.dependencies.queried} answered, ${run.dependencies.failed} failed`,
    );
    if (run.receipt.incomplete.length > 0) {
      console.error(`Incomplete: ${run.receipt.incomplete.join('; ')}`);
    }
    return run.exitCode;
  } catch (error) {
    if (error instanceof ReviewUsageError || error instanceof ParsedError) {
      console.error(`${error.message}`);
      return 2;
    }
    console.error(`arniko review could not run: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }
}
