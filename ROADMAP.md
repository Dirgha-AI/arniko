# Roadmap

Scope: this repository only. This is a private working copy of Arniko. No external project work is included.

## Status

- v0.2.0 is the current release line.
- Verified on 23 Nov 2026: 57 tests pass, TypeScript typecheck clean.
- Rust workspace and WASM shield are present; validate them with `cargo test --workspace`.

## Near-term

1. **CI**
   - Add or verify a GitHub Actions workflow that runs install, typecheck, tests, build, and Rust tests.
   - Keep it read-only; no publish or deploy jobs without explicit approval.

2. **Documentation consistency**
   - Keep README badges linked to real test results.
   - Keep package version, changelog and release-readiness notes aligned.
   - Decide with the owner whether package metadata should point to the public official repo or this private working copy.

3. **Scanner coverage**
   - Audit the claimed 36-tool coverage against actual adapters.
   - For missing external CLIs, ensure graceful skip behavior and clear reporting.
   - Add regression tests where a scanner is claimed but not actually runnable.

4. **Rust and WASM validation**
   - Run `cargo test --workspace` in CI and locally.
   - Verify `wasm/lokahi_gate.wasm` is loadable and versioned.
   - Document the Rust crates and their role in the public README.

5. **Release packaging**
   - Verify `pnpm build` output in `dist/`.
   - Confirm package `files` list includes everything needed for npm publishing.
   - Do not publish or create releases without explicit permission.

6. **Security hardening**
   - Periodic secret scan of tracked files.
   - Dependency audit.
   - Validate API-key middleware and fail-closed behavior.

## Explicitly out of scope here

- Robotics, teleoperation, model serving, tunnels, or Dirgha platform work.
- Managed operator services.
- Any remote repository operation without explicit authorization.
