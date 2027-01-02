/**
 * Central CLI fail-closed parser, per-command format allowlist, and help routing.
 *
 * A missing or invalid value on a central option must refuse before any scanner
 * or file walk starts, rather than silently scanning `.`, broadening `--tools`
 * to the default scanner set, checking all IaC frameworks, or dropping a
 * `--token-price`. Commands with narrower output formats (`sbom`, `cost`, `iac`)
 * must refuse unsupported `--format` values rather than silently writing a
 * different document type.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const REPO_ROOT = join(import.meta.dirname, "..");
const CLI_PATH = join(REPO_ROOT, "dist", "cli.js");

const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "arniko-cli-fail-closed-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface CliRun {
  status: number;
  stdout: string;
  stderr: string;
}

function runBuiltCli(args: string[], cwd: string = REPO_ROOT): CliRun {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      cwd,
      encoding: "utf8",
      timeout: 30_000,
      env: { ...process.env, VITEST: "true", SEMGREP_ENABLE_VERSION_CHECK: "0" },
    });
    return { status: 0, stdout, stderr: "" };
  } catch (error) {
    const failure = error as { status?: number; stdout?: string; stderr?: string };
    return {
      status: failure.status ?? 1,
      stdout: failure.stdout ?? "",
      stderr: failure.stderr ?? "",
    };
  }
}

describe("central option validation fails closed before scanning", () => {
  it("refuses bare --target and --target followed by another flag", () => {
    const bare = runBuiltCli(["scan", "--target"]);
    expect(bare.status).toBe(3);
    expect(bare.stdout).toBe("");
    expect(bare.stderr).toContain("--target needs a file or directory path");

    const followedByFlag = runBuiltCli(["scan", "--target", "--format", "json"]);
    expect(followedByFlag.status).toBe(3);
    expect(followedByFlag.stdout).toBe("");
    expect(followedByFlag.stderr).toContain("--target needs a file or directory path");
  });

  it("refuses bare --tools, flag-swallowing --tools, and empty comma lists", () => {
    for (const argv of [
      ["scan", "--tools"],
      ["scan", "--tools", "--format", "json"],
      ["scan", "--tools", " , "],
    ]) {
      const res = runBuiltCli(argv);
      expect(res.status).toBe(3);
      expect(res.stdout).toBe("");
      expect(res.stderr).toContain("--tools needs a comma-separated scanner list");
    }
  });

  it("refuses invalid or missing --framework instead of scanning all IaC frameworks", () => {
    const dir = scratch();
    writeFileSync(join(dir, "main.tf"), "resource \"null_resource\" \"x\" {}\n");

    const invalid = runBuiltCli(["iac", "--framework", "not-a-framework", "--target", dir]);
    expect(invalid.status).toBe(3);
    expect(invalid.stdout).toBe("");
    expect(invalid.stderr).toContain("--framework not-a-framework is not a supported IaC framework");

    const bare = runBuiltCli(["iac", "--target", dir, "--framework"]);
    expect(bare.status).toBe(3);
    expect(bare.stdout).toBe("");
    expect(bare.stderr).toContain("--framework needs an IaC framework");
  });

  it("refuses missing, negative, or non-numeric --token-price", () => {
    const dir = scratch();
    writeFileSync(join(dir, "index.ts"), "export const x = 1;\n");

    for (const argv of [
      ["cost", "--token-price", "not-a-price", "--target", dir],
      ["cost", "--token-price", "-5", "--target", dir],
      ["cost", "--target", dir, "--token-price"],
    ]) {
      const res = runBuiltCli(argv);
      expect(res.status).toBe(3);
      expect(res.stdout).toBe("");
      expect(res.stderr).toContain("--token-price needs a non-negative number");
    }
  });

  it("refuses invalid --prove-limit and --prove-timeout values", () => {
    const badLimit = runBuiltCli(["scan", "--prove-limit", "abc"]);
    expect(badLimit.status).toBe(3);
    expect(badLimit.stderr).toContain("--prove-limit needs a non-negative integer");

    const badTimeout = runBuiltCli(["scan", "--prove-timeout", "0"]);
    expect(badTimeout.status).toBe(3);
    expect(badTimeout.stderr).toContain("--prove-timeout needs a positive number of seconds");
  });
});

describe("per-command --format allowlists refuse mismatched document types", () => {
  it("refuses non-SBOM formats on `arniko sbom` before reading manifests", () => {
    const dir = scratch();
    for (const format of ["json", "sarif", "table", "md"]) {
      const res = runBuiltCli(["sbom", "--format", format, "--target", dir]);
      expect(res.status).toBe(2);
      expect(res.stdout).toBe("");
      expect(res.stderr).toContain(`${format} is not an SBOM format`);
      expect(res.stderr).toContain("cyclonedx-json or spdx-json");
    }
  });

  it("refuses non-cost formats on `arniko cost` before estimating", () => {
    const dir = scratch();
    writeFileSync(join(dir, "index.ts"), "export const x = 1;\n");
    for (const format of ["sarif", "junit", "cyclonedx-json"]) {
      const res = runBuiltCli(["cost", "--format", format, "--target", dir]);
      expect(res.status).toBe(3);
      expect(res.stdout).toBe("");
      expect(res.stderr).toContain(`${format} is not a cost preview format`);
      expect(res.stderr).toContain("table or json");
    }
  });

  it("refuses non-IaC formats on `arniko iac` before scanning", () => {
    const dir = scratch();
    for (const format of ["sarif", "cyclonedx-json"]) {
      const res = runBuiltCli(["iac", "--format", format, "--target", dir]);
      expect(res.status).toBe(3);
      expect(res.stdout).toBe("");
      expect(res.stderr).toContain(`${format} is not an IaC format`);
    }
  });
});

describe("delegated help routing and unknown top-level command stderr hygiene", () => {
  it("routes `energy --help`, `banking --help`, and `rules --help` to their own usage pages", () => {
    const energy = runBuiltCli(["energy", "--help"]);
    expect(energy.status).toBe(0);
    expect(energy.stdout).toContain("arniko energy");
    expect(energy.stdout).not.toContain("COMMANDS:\n  scan");

    const banking = runBuiltCli(["banking", "--help"]);
    expect(banking.status).toBe(0);
    expect(banking.stdout).toContain("arniko banking");
    expect(banking.stdout).not.toContain("COMMANDS:\n  scan");

    const rules = runBuiltCli(["rules", "--help"]);
    expect(rules.status).toBe(0);
    expect(rules.stdout).toContain("arniko rules test");
    expect(rules.stdout).not.toContain("COMMANDS:\n  scan");

    const rulesShort = runBuiltCli(["rules", "-h"]);
    expect(rulesShort.status).toBe(0);
    expect(rulesShort.stdout).toContain("arniko rules test");
  });

  it("writes unknown top-level command errors to stderr without polluting stdout", () => {
    const res = runBuiltCli(["totally-bogus-cmd"]);
    expect(res.status).toBe(1);
    expect(res.stdout).toBe("");
    expect(res.stderr).toContain("Unknown command: totally-bogus-cmd");
    expect(res.stderr).toContain("arniko --help");
  });
});
