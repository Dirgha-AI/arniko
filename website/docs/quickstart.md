---
title: Quickstart
sidebar_position: 2
---

# Quickstart

This page takes a fresh clone to a first scan in about five minutes. It needs
Node 22.13 or newer, pnpm, and one scanner binary. Nothing else: no database, no
configuration file, no account.

## Platform support

Linux is the supported platform. CI runs the suite on `ubuntu-24.04`, and the
release artifacts are built and verified there. Native Windows is not supported:
run Arniko in WSL2 or a Linux container, because the scanner fixtures and
several tool binaries assume a POSIX environment. macOS is not covered by CI.

## 1. Build it

```bash
git clone https://github.com/Dirgha-AI/arniko.git
cd arniko
pnpm install --frozen-lockfile
pnpm build
node dist/cli.js --version
```

`pnpm build` compiles TypeScript into `dist/`. It also tries to compile the
native VEX addon, and skips that step when no Rust toolchain is present. To skip
it deliberately, set `ARNIKO_SKIP_NATIVE_BUILD=1`.

The package is `@dirgha/arniko` and it is not on npm yet, so there is no
`npm install -g` step. Run `node dist/cli.js` from the checkout, or link it with
`npm link`. (Older text used `pnpm link --global`; pnpm removed that flag in
v10, and it exits 2 on pnpm 12.)

## 2. Install one scanner

Arniko drives external scanners rather than replacing them. It runs whichever
ones are on `PATH` and reports the rest as skipped.

```bash
mkdir -p ~/bin && cd ~/bin
curl -fsSL -o opengrep \
  https://github.com/opengrep/opengrep/releases/download/v2.0.0/opengrep_linux_x86
chmod +x opengrep
export PATH="$HOME/bin:$PATH"
```

Every adapter states the exact binary name it looks for, so a missing one is
named in the output. The [adapters page](/reference/adapters) lists all of them
with their licences.

## 3. Give the scanner a rule

Opengrep ships with Arniko's own rule pack, in `rules/first-party`: six classes
for JavaScript, TypeScript, Python and Java. It is on disk, so a scan works with
no network and no configuration.

The demo below writes its own rule instead, because a published pack keeps moving
and the output on this page has to be the output you get. Arniko passes each rule
source to opengrep as its own `--config`.

```bash
mkdir -p ~/demo/src ~/demo/rules && cd ~/demo
```

`src/app.ts` holds one command that a request can reach and one that it cannot:

```ts title="src/app.ts"
import express from 'express';
import { exec } from 'node:child_process';

const app = express();

app.get('/convert', (req, res) => {
  const name = req.query.name as string;
  exec(`convert ${name} out.png`, () => undefined);
  res.send('ok');
});

export function adminRebuild() {
  exec('make rebuild');
}

app.listen(3000);
```

```yaml title="rules/command-injection.yml"
rules:
  - id: demo.command-injection
    languages: [typescript, javascript]
    severity: ERROR
    message: A request value reaches a shell command.
    metadata:
      cwe: "CWE-78"
    patterns:
      - pattern-either:
          - pattern: exec(...)
          - pattern: execSync(...)
```

## 4. Scan

```bash
OPENGREP_RULES=./rules/command-injection.yml \
  node /path/to/arniko/dist/cli.js scan --target . --tools opengrep
```

Drop `OPENGREP_RULES` and the scan runs against the first-party pack instead.

That is a real run, with colour stripped:

```text
Starting scan of . with 1 tool(s)...

SCANNER  | STATUS    | DURATION | FINDINGS
---------+-----------+----------+---------
opengrep | completed | 887ms    | 2

Graph: 1 file, 1 entry point, 2 sinks; indexed in 32ms (full); 2 of 2 findings analysed, 1 with a recorded path.

STATE       | SEVERITY      | CONFIDENCE        | FILE:LINE                                | FIRST HOP    | LAST HOP     | SCANNER
------------+---------------+-------------------+------------------------------------------+--------------+--------------+---------
Reachable   | high severity | medium confidence | /home/user/.capy/work/demo/src/app.ts:8  | GET /convert | GET /convert | opengrep
Unreachable | high severity | high confidence   | /home/user/.capy/work/demo/src/app.ts:13 | -            | -            | opengrep

2 findings in the analysed subset: 1 reachable, 1 unreachable. 1 of 1 scanners completed.
Coverage: 1 of 1 scanners completed. Code: 1 of 1 source file analysed.
Weighted risk: 10 of 100 across 2 findings.
Risk 10 high · worst P2 · P2 1 · P4 1
```

Your paths differ; the states do not.

The scanner reported the same rule twice. Arniko then asked the code graph about
each one and got two different answers.

- Line 8 sits in a route handler. `req.query.name` reaches `exec`, and the path
  runs from `GET /convert` to the sink, so the state is `reachable`.
- Line 13 sits in `adminRebuild`, which no entry point calls. The analysis
  completed and found no route, so the state is `unreachable`.

No model ran. The graph read the code.

## 5. Read what it did not do

Run the same scan without opengrep on `PATH`:

```text
SCANNER  | STATUS    | DURATION | FINDINGS
---------+-----------+----------+---------
opengrep | skipped   | -        | 0
  opengrep CLI not found (checked `opengrep --version`); install from https://github.com/opengrep/opengrep#installation
1 scanner(s) skipped and did not check anything: opengrep

Scan did not run: no scanner completed a scan: opengrep skipped (opengrep CLI not found (checked `opengrep --version`); install from https://github.com/opengrep/opengrep#installation)

Graph: not needed — no finding carried a file and line, so nothing was indexed.
```

The exit code is 1. The scan does not print a findings table and does not claim
the code is clean. This is the behaviour the
[coverage page](/reference/coverage) describes in full.

## 6. Take the document, not the table

Every format is a projection of one document. Ask for JSON and pipe it anywhere.

```bash
OPENGREP_RULES=./rules/command-injection.yml \
  node /path/to/arniko/dist/cli.js scan --target . --tools opengrep \
  --format json --output scan.json
```

The document validates against `schema/findings-2.schema.json` in this
repository before it is written. A document that fails validation is a bug, and the CLI
exits non-zero rather than emitting it. The
[findings contract](/reference/findings-contract) describes every field.

## Where to go next

- [The six states](/concepts/finding-states): what each state claims, and the
  evidence it needs.
- [Reachability](/concepts/reachability): how the graph answers, and where it is
  approximate.
- [The proof layer](/concepts/proof): how a finding becomes `exploitable`.
- [Deployment](/operations/deployment): the API, Docker and Postgres.
