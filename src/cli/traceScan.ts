/**
 * `arniko trace-scan`: assess a Dirgha tool-audit JSONL trace against a
 * persisted/signed runtime baseline and emit (or verify) an Ed25519-signed
 * `TraceAssessment` JSON document for Lokahi policy consumption (WP-B2).
 */

import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import type { SignedBaselineBundle } from "../monitors/runtimeGovernance.js";
import {
  assessAgentTrace,
  type TraceAssessment,
  verifyTraceAssessment,
} from "../monitors/traceBridge.js";
import { type FlagSchema, flagString, flagTrue, parseFlags } from "./flags.js";

const TRACE_SCAN_SCHEMA: FlagSchema = {
  value: new Set([
    "trace",
    "db",
    "task-type",
    "principal",
    "run-id",
    "sign-key",
    "key-id",
    "baseline-bundle",
    "baseline-pub",
    "baseline-key-id",
    "min-signals",
    "out",
    "verify",
    "verify-pub",
  ]),
  boolean: new Set(["help", "h"]),
};

const USAGE = `arniko trace-scan — assess an agent tool-audit JSONL trace and emit a signed TraceAssessment

USAGE:
  arniko trace-scan --trace <file.jsonl> --db <baselines.sqlite> --sign-key <ed25519-priv.pem> --key-id <id> [options]
  arniko trace-scan --verify <assessment.json> --verify-pub <ed25519-pub.pem> [--key-id <id>]

ASSESSMENT OPTIONS:
  --trace <file>            Path to Dirgha tool-audit JSONL trace (required)
  --db <sqlite>             Path to file-backed SQLite baseline store (required; :memory: refused)
  --sign-key <pem>          Path to Ed25519 PKCS#8 private key PEM for signing assessment (required)
  --key-id <id>             Key identifier recorded in the signed assessment (required)
  --task-type <name>        Task type baseline key (falls back to task_type in trace JSONL)
  --principal <id>          Verified principal identifier (falls back to principal_id in trace JSONL)
  --run-id <id>             Run identifier (falls back to run_id in trace JSONL)
  --baseline-bundle <json>  Optional signed baseline bundle to import before assessment
  --baseline-pub <pem>      Ed25519 SPKI public key PEM used to verify --baseline-bundle
  --baseline-key-id <id>    Optional pinned key id for --baseline-bundle
  --min-signals <n>         Minimum actionable signals required to recommend pause (integer >= 2, default: 2)
  --out <file>              Write signed TraceAssessment JSON to file instead of stdout

VERIFICATION OPTIONS:
  --verify <file>           Verify an existing signed TraceAssessment JSON document offline
  --verify-pub <pem>        Ed25519 SPKI public key PEM to verify the assessment signature
  --key-id <id>             Optional pinned key id expected on the assessment

EXIT CODES:
  0  assessment emitted or signature verified
  1  assessment verification failed or runtime/store error
  2  usage or input syntax error
`;

export async function handleTraceScanCommand(argv: string[]): Promise<number> {
  const { positional, flags, unknown, errors } = parseFlags(argv, TRACE_SCAN_SCHEMA);
  if (flagTrue(flags, "help") || flagTrue(flags, "h") || positional[0] === "help") {
    process.stdout.write(USAGE);
    return 0;
  }
  if (unknown.length > 0 || errors.length > 0) {
    for (const flag of unknown) process.stderr.write(`Unknown option: ${flag}\n`);
    for (const err of errors) process.stderr.write(`${err}\n`);
    process.stderr.write("Run: arniko trace-scan --help\n");
    return 2;
  }
  if (positional.length > 0) {
    process.stderr.write(`Unexpected positional argument: ${positional[0]}\nRun: arniko trace-scan --help\n`);
    return 2;
  }

  const verifyPath = flagString(flags, "verify");
  if (verifyPath !== undefined) {
    const verifyPubPath = flagString(flags, "verify-pub");
    if (!verifyPubPath) {
      process.stderr.write("--verify requires --verify-pub <pem>\nRun: arniko trace-scan --help\n");
      return 2;
    }
    try {
      const assessment = JSON.parse(readFileSync(resolve(verifyPath), "utf8")) as TraceAssessment;
      const publicKeyPem = readFileSync(resolve(verifyPubPath), "utf8");
      const payload = verifyTraceAssessment(assessment, {
        publicKeyPem,
        expectedKeyId: flagString(flags, "key-id"),
      });
      process.stdout.write(
        `${JSON.stringify({ verified: true, key_id: assessment.key_id, assessment_sha256: assessment.assessment_sha256, suggested_action: payload.suggested_action, signal_count: payload.risk_signals.length }, null, 2)}\n`,
      );
      return 0;
    } catch (err) {
      process.stderr.write(
        `trace-scan verification failed: ${err instanceof Error ? err.message : String(err)}\n`,
      );
      return 1;
    }
  }

  const tracePath = flagString(flags, "trace");
  const dbPath = flagString(flags, "db");
  const signKeyPath = flagString(flags, "sign-key");
  const keyId = flagString(flags, "key-id");
  if (!tracePath || !dbPath || !signKeyPath || !keyId) {
    process.stderr.write(
      "trace-scan requires --trace <file>, --db <sqlite>, --sign-key <pem>, and --key-id <id>\nRun: arniko trace-scan --help\n",
    );
    return 2;
  }

  const minSignalsRaw = flagString(flags, "min-signals");
  let minSignalsForPause: number | undefined;
  if (minSignalsRaw !== undefined) {
    if (!/^\d+$/.test(minSignalsRaw) || Number(minSignalsRaw) < 2) {
      process.stderr.write(`--min-signals must be an integer >= 2, got "${minSignalsRaw}"\n`);
      return 2;
    }
    minSignalsForPause = Number(minSignalsRaw);
  }

  const bundlePath = flagString(flags, "baseline-bundle");
  const baselinePubPath = flagString(flags, "baseline-pub");
  if (bundlePath && !baselinePubPath) {
    process.stderr.write("--baseline-bundle requires --baseline-pub <pem>\n");
    return 2;
  }

  try {
    const jsonl = readFileSync(resolve(tracePath), "utf8");
    const privateKeyPem = readFileSync(resolve(signKeyPath), "utf8");
    const baselineBundle = bundlePath
      ? (JSON.parse(readFileSync(resolve(bundlePath), "utf8")) as SignedBaselineBundle)
      : undefined;
    const baselinePublicKeyPem = baselinePubPath ? readFileSync(resolve(baselinePubPath), "utf8") : undefined;

    const assessment = await assessAgentTrace(jsonl, {
      dbPath: resolve(dbPath),
      principalId: flagString(flags, "principal"),
      runId: flagString(flags, "run-id"),
      taskType: flagString(flags, "task-type"),
      privateKeyPem,
      keyId,
      minSignalsForPause,
      baselineBundle,
      baselinePublicKeyPem,
      baselineKeyId: flagString(flags, "baseline-key-id"),
    });

    const rendered = `${JSON.stringify(assessment, null, 2)}\n`;
    const outPath = flagString(flags, "out");
    if (outPath) {
      writeFileSync(resolve(outPath), rendered, "utf8");
    } else {
      process.stdout.write(rendered);
    }
    return 0;
  } catch (err) {
    process.stderr.write(`trace-scan failed: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}
