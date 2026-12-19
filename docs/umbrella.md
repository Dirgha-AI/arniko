# The Arniko suite

Arniko is the entry point for every security capability Dirgha ships. One
command, one vocabulary, and the parts you do not have are named rather than
silently skipped. Decision 0038 records why; this page is the user's view.

## Start here

```
arniko suite            # what the suite contains, and how to install each part
arniko suite doctor     # what is installed on this machine, and what is not
```

`doctor` exits 1 only when something the binary itself needs is missing. An
optional module that is absent is a row with a reason and a one-line install
command, never a failure.

## The parts

| You want | Run | Backed by |
|---|---|---|
| Scan code, IaC, containers, supply chain | `arniko scan`, `iac`, `sbom`, `ci` | `@dirgha/arniko` |
| Test a running app under a signed mandate | `arniko engage`, `attack`, `target` | `@dirgha/arniko` |
| Verify a receipt offline | `arniko verify`, `witness` | `@dirgha/arniko` (+ Hetu when installed) |
| Decide whether an agent action may run | `arniko gate -- …` | `lokahi` |
| Ask the decision model for a second opinion | `arniko decide -- …` | `arniko-ddm` |
| Measure what a system can identify | `arniko bounds -- …` | `authority-bounds` |
| Run simulations and campaigns | `arniko lab -- …` | `@dirgha/lab-*` |

## The rules that do not change

- **Fail closed.** `arniko gate` without Lokahi refuses (exit 2) instead of
  running the action ungated.
- **No shell.** Module arguments are passed as an argv array.
- **One name per thing.** The umbrella is `arniko`; the decision model is
  `arniko-ddm`; the gate is `lokahi`.
- **Local first.** No telemetry, and every receipt verifies without calling a
  Dirgha server.
- **Honest output.** A module that did not run is reported as not run.
