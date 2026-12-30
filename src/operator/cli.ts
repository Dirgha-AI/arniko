/**
 * `arniko operator` — watch `ArnikoScan` resources and put the result on them.
 *
 * The command does one thing before it claims to be watching: it asks the API
 * who it is. A deployment with a bad token or an untrusted CA would otherwise
 * report an empty queue, which is the same output as a healthy operator with
 * nothing to do.
 *
 * `--once` runs a single pass and exits 1 when the pass could not be completed,
 * which is what a CronJob or a CI step needs. `--check` makes only that identity
 * call and exits, which is what the Deployment's probes run.
 */

import { configFromEnvironment, createClient, type KubernetesConfig } from './client.js';
import { Operator } from './operator.js';
import { createScanRunner } from './scan.js';
import { ArnikoOrchestrator } from '../orchestrator.js';
import { scanners as scannerRegistry } from '../scanners/index.js';
import { logger } from '../observability/logger.js';

interface Flags {
  namespace: string | null;
  help: boolean;
  once: boolean;
  check: boolean;
  intervalSeconds: number;
  apiUrl: string | null;
  token: string | null;
  caFile: string | null;
  insecure: boolean;
  errors: string[];
}

export function parseOperatorFlags(argv: string[]): Flags {
  const flags: Flags = {
    namespace: null,
    help: false,
    once: false,
    check: false,
    intervalSeconds: 30,
    apiUrl: null,
    token: null,
    caFile: null,
    insecure: false,
    errors: [],
  };

  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index]!;
    const value = () => {
      const next = argv[index + 1];
      if (next === undefined || next.startsWith('--')) {
        flags.errors.push(`${flag} needs a value`);
        return null;
      }
      index += 1;
      return next;
    };

    switch (flag) {
      case '--namespace':
      case '-n': {
        const given = value();
        if (given) flags.namespace = given;
        break;
      }
      case '--once':
        flags.once = true;
        break;
      case '--check':
        flags.check = true;
        break;
      case '--help':
      case '-h':
        flags.help = true;
        break;
      case '--interval': {
        const given = value();
        if (given === null) break;
        const seconds = Number(given);
        if (!Number.isInteger(seconds) || seconds < 1) {
          flags.errors.push(`--interval must be a whole number of seconds, got '${given}'`);
          break;
        }
        flags.intervalSeconds = seconds;
        break;
      }
      case '--api-url': {
        const given = value();
        if (given) flags.apiUrl = given;
        break;
      }
      case '--token': {
        const given = value();
        if (given) flags.token = given;
        break;
      }
      case '--ca-file': {
        const given = value();
        if (given) flags.caFile = given;
        break;
      }
      case '--insecure':
        flags.insecure = true;
        break;
      default:
        flags.errors.push(`unknown flag ${flag}`);
    }
  }

  // `--help` answers before the missing-namespace complaint: a caller asking
  // what the flags are should not be told off for not passing them.
  if (!flags.namespace && !flags.help) {
    // Defaulting to "all namespaces" would hand an operator a cluster-wide
    // read it was never granted, and failing 403 later looks like a permissions
    // problem rather than a missing flag.
    flags.errors.push('--namespace is required');
  }
  // One runs a reconcile pass and the other only asks the API who the operator
  // is. Accepting both would make which one wins an accident of ordering.
  if (flags.check && flags.once) {
    flags.errors.push('--check and --once cannot be combined');
  }
  return flags;
}

function configFor(flags: Flags): KubernetesConfig {
  const base = configFromEnvironment({
    ...process.env,
    ...(flags.apiUrl ? { ARNIKO_KUBERNETES_API_URL: flags.apiUrl } : {}),
    ...(flags.token ? { ARNIKO_KUBERNETES_TOKEN: flags.token } : {}),
    ...(flags.caFile ? { ARNIKO_KUBERNETES_CA_FILE: flags.caFile } : {}),
    ...(flags.insecure ? { ARNIKO_KUBERNETES_CA: 'insecure' } : {}),
  });
  return base;
}

const USAGE = `usage: arniko operator --namespace <ns> [--once | --check] [--interval <seconds>]

  --namespace, -n <ns>   The namespace to watch. Required.
  --once                 Run one reconcile pass and exit. Exit 1 if it could not finish.
  --check                Check the API identity and permission, then exit. No scan runs.
  --interval <seconds>   Seconds between passes. Default 30.
  --api-url <url>        Overrides the in-cluster API address.
  --token <token>        Overrides the mounted service account token.
  --ca-file <path>       Overrides the mounted cluster CA.
  --insecure             Skip certificate verification. For a test cluster only.

Prints nothing for a namespace it cannot read, and exits 1 rather than looping.`;

export async function handleOperatorCommand(argv: string[]): Promise<number> {
  const flags = parseOperatorFlags(argv);

  if (flags.help) {
    console.log(USAGE);
    return 0;
  }

  if (flags.errors.length > 0) {
    for (const error of flags.errors) console.error(`arniko operator: ${error}`);
    console.error(USAGE);
    return 2;
  }

  if (flags.check) {
    // The probe path: the same identity call the operator makes at startup,
    // without loading the scanners or running a reconcile pass.
    try {
      const config = configFor(flags);
      const client = createClient(config);
      const identity = await client.whoAmI(flags.namespace!);
      console.log(`arniko operator: ${identity}`);
      return 0;
    } catch (error) {
      console.error(
        `arniko operator: the check failed: ${error instanceof Error ? error.message : String(error)}`
      );
      return 1;
    }
  }

  const orchestrator = new ArnikoOrchestrator({
    concurrency: Number(process.env.ARNIKO_SCAN_CONCURRENCY) || 1,
    scanners: Object.fromEntries(Object.keys(scannerRegistry).map((tool) => [tool, { enabled: true }])),
  });

  let client;
  let config;
  try {
    config = configFor(flags);
  } catch (error) {
    // A deployment that never had a token is not a cluster that went away, and
    // the two need different fixes.
    console.error(
      `arniko operator: the Kubernetes configuration is incomplete: ${error instanceof Error ? error.message : String(error)}`
    );
    await orchestrator.close();
    return 1;
  }

  try {
    client = createClient(config);
    const identity = await client.whoAmI(flags.namespace!);
    logger.info('operator.authenticated', { detail: identity });
  } catch (error) {
    console.error(
      `arniko operator: could not read the cluster: ${error instanceof Error ? error.message : String(error)}`
    );
    await orchestrator.close();
    return 1;
  }

  const operator = new Operator({
    client,
    namespace: flags.namespace!,
    log: logger,
    scan: createScanRunner({ orchestrator }),
  });

  const onePass = async (): Promise<number> => {
    try {
      const summary = await operator.step();
      logger.info('operator.step', { ...summary });
      return 0;
    } catch (error) {
      console.error(
        `arniko operator: the reconcile pass failed: ${error instanceof Error ? error.message : String(error)}`
      );
      return 1;
    }
  };

  if (flags.once) {
    const code = await onePass();
    await orchestrator.close();
    return code;
  }

  console.log(`Watching ${flags.namespace} every ${flags.intervalSeconds}s.`);
  let stopping = false;
  const stop = () => {
    stopping = true;
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);

  while (!stopping) {
    // A failed pass does not stop the operator: the cluster may be briefly
    // unreachable, and nothing is claimed while it is.
    await onePass();
    for (let waited = 0; waited < flags.intervalSeconds * 1000 && !stopping; waited += 250) {
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }

  await orchestrator.close();
  return 0;
}
