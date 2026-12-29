# Robotics supply-chain gate

`arniko robotics gate` checks one exported ROS 2 robotics package and its JS/WASM and Python/LeRobot dependencies. It reads the URDF and SRDF export, `package.xml`, `CMakeLists.txt`, the controller YAML, `package.json`, `requirements*.txt`, `pyproject.toml`, Python policy source and WASM modules.

```sh
arniko robotics gate <dir> [--out <dir>] [--signing-key <pem>] [--json] [--now <iso>]
```

Exit code `0` passes. Exit code `1` fails on an error finding, an empty target or a silent pass. Exit code `2` means the command could not run.

## Check families

Each family runs only when its artifacts exist in the target.

| Family | Artifacts | What it checks |
| --- | --- | --- |
| `js_deps` | `package.json` | Exact pins for robotics packages, a lockfile beside `package.json`, no unpinned ranges |
| `wasm` | `*.wasm` | WASM magic, version 1 and section framing, with a SHA-256 inventory |
| `python_deps` | `requirements*.txt`, `pyproject.toml`, `*.py` | Exact pins for the LeRobot/PyTorch stack and no `trust_remote_code=True` |
| `urdf` | `*.urdf` | Joint limits, effort and velocity bounds, duplicate joints, links, mimic targets |
| `srdf` | `*.srdf` | Group chains, joints, links and group states against the matching URDF |
| `ros2_package` | `package.xml`, `CMakeLists.txt` | Name, semver, licence, maintainer, an `ament_` dependency, `project()` and `ament_package()` |
| `controllers` | `*.yaml` with `ros__parameters` or `joint_limits` | Controller joints against the URDF, valid bounds on enabled `joint_limits`, no disabled velocity or effort limit |

Finding codes carry the family prefix, such as `urdf.joint_limit_missing`, `pydeps.unpinned_dependency`, `js.lockfile_missing` and `wasm.invalid_header`.

## Coverage honesty

`--json` prints one coverage entry per family. A family with no artifact is `not_run` with a reason, never clean. A silent pass is a family reporting `checked` with an empty artifact list.

The gate fails when `silent_passes` is above zero and reports `silent_pass_rate` as a fraction of families. An empty target fails with `gate.no_robotics_artifacts`.

## Emissions

With `--out <dir>` the gate writes:

- `robotics-sbom.cdx.json`: a validated CycloneDX 1.6 SBOM with the dependency inventory plus ROS 2 package, URDF and WASM components (WASM and URDF carry their SHA-256), and gate properties in `metadata.properties`. An invalid document adds a `sbom.invalid_document` finding.
- `robotics-vex.openvex.json`: an OpenVEX 0.2.0 document with one statement per finding; error findings are `affected` with an action statement and warnings are `under_investigation`.
- `robotics-vex.openvex.json.sig`: a detached Ed25519 signature over the exact OpenVEX bytes, written when `--signing-key <pem>` names an Ed25519 private key. Another key type is refused.
- `robotics-vex.csaf.json`: a CSAF 2.0 attestation when the native VEX engine is built and the gate has findings; otherwise the record says `not_run` with a reason.
- `robotics-gate.json`: the full result with verdict, coverage, findings, artifacts and the emissions list.
