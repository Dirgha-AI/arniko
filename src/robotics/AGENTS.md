# `src/robotics/` — robotics supply-chain gate

## Purpose

`arniko robotics gate` checks one exported ROS 2 robotics package and its
JS/WASM and Python/LeRobot dependencies: URDF and SRDF, `package.xml`,
`CMakeLists.txt`, the controller YAML, `package.json`, `requirements*.txt`,
`pyproject.toml` and `*.wasm`. `checks.ts` and `deps.ts` hold the pure checks,
`gate.ts` walks the target and records coverage, `emit.ts` writes the SBOM,
OpenVEX and CSAF records, and `cli.ts` is the CLI.

## Invariants

- **Coverage is honest.** A family with no artifact is `not_run` with a reason,
  never clean; a claimed check without artifacts is a silent pass and fails.
- **Checks are pure.** No network, no writes, no clock beyond `--now`.
- **Findings carry stable codes and a family prefix**, never downgraded.

## Tests

`tests/robotics/robotics-gate.test.ts` covers the ROS 2 families with clean and
broken fixtures, coverage and silent-pass accounting, and the CLI exit codes;
`tests/robotics/robotics-deps-emit.test.ts` covers the dependency and WASM
families, the seven-family gate and the emissions.

## Owner

Department 4 — Contract and reporting.

## Never

- Never mark a family `checked` with an empty artifact list.
- Never add a family without a fixture, a test and a coverage entry.
