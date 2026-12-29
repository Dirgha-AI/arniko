# Robotics supply-chain gate

`arniko robotics gate` checks one exported ROS 2 robotics package: the URDF and SRDF export, `package.xml`, `CMakeLists.txt` and the controller YAML.

```sh
arniko robotics gate <dir> [--json] [--now <iso>]
```

Exit code `0` passes. Exit code `1` fails on an error finding, an empty target or a silent pass. Exit code `2` means the command could not run.

## Check families

Each family runs only when its artifacts exist in the target.

| Family | Artifacts | What it checks |
| --- | --- | --- |
| `urdf` | `*.urdf` | Joint limits, effort and velocity bounds, duplicate joints, links, mimic targets |
| `srdf` | `*.srdf` | Group chains, joints, links and group states against the matching URDF |
| `ros2_package` | `package.xml`, `CMakeLists.txt` | Name, semver, licence, maintainer, an `ament_` dependency, `project()` and `ament_package()` |
| `controllers` | `*.yaml` with `ros__parameters` or `joint_limits` | Controller joints against the URDF, valid bounds on enabled `joint_limits`, no disabled velocity or effort limit |

Finding codes carry the family prefix, such as `urdf.joint_limit_missing` and `controllers.unbounded_joint_limit`.

## Coverage honesty

`--json` prints one coverage entry per family. A family with no artifact is `not_run` with a reason, never clean. A silent pass is a family reporting `checked` with an empty artifact list.

The gate fails when `silent_passes` is above zero and reports `silent_pass_rate` as a fraction of families. An empty target fails with `gate.no_robotics_artifacts`.
