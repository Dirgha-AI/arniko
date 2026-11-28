#!/usr/bin/env bash
# Rebuild `wasm/lokahi_gate.wasm` from the Dirgha Code crate that owns it.
#
# The gate is not written in this repo. It is `crates/lokahi-gate` from
# https://github.com/Dirgha-AI/dirgha-code, pinned below, and vendored here as a
# binary so `arnikoMiddleware` can evaluate requests without a Rust toolchain at
# runtime. This script is the only supported way to refresh that binary: it
# builds the pinned commit with the pinned toolchain and refuses to install an
# artifact whose SHA-256 does not match `wasm/lokahi_gate.wasm.sha256`.
#
# Usage:
#   scripts/build-wasm.sh           # rebuild and verify against the recorded checksum
#   scripts/build-wasm.sh --write   # rebuild, verify the build is self-consistent, and install
#
# A --write run is how the checksum changes: it installs the new binary and
# rewrites `wasm/lokahi_gate.wasm.sha256` in the same step. Review the diff.
#
# Rust does not promise bit-identical output across toolchains, so a different
# rustc than the one pinned here produces a different hash. That is a hard stop,
# not a warning: bump RUST_TOOLCHAIN deliberately, in the same commit as the
# binary, so the checksum always names the toolchain that produced it.

set -euo pipefail

DIRGHA_REPO="${DIRGHA_REPO:-https://github.com/Dirgha-AI/dirgha-code}"
DIRGHA_COMMIT="8307f85354a000997c21e051edd4158030c3bb73"
RUST_TOOLCHAIN="1.99.0"
WASM_TARGET="wasm32-unknown-unknown"
CRATE="lokahi-gate"
ARTIFACT="lokahi_gate.wasm"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST_DIR="${REPO_ROOT}/wasm"
DEST="${DEST_DIR}/${ARTIFACT}"
CHECKSUM_FILE="${DEST}.sha256"
WORK_DIR="${ARNIKO_WASM_BUILD_DIR:-${TMPDIR:-/tmp}/arniko-wasm-build}"
CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"

write=0
for arg in "$@"; do
  case "${arg}" in
    --write) write=1 ;;
    -h|--help) sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "error: unknown argument '${arg}'" >&2; exit 2 ;;
  esac
done

fail() {
  echo "" >&2
  echo "BUILD FAILED: $*" >&2
  exit 1
}

command -v cargo >/dev/null || fail "cargo not found; install Rust ${RUST_TOOLCHAIN}"
command -v git >/dev/null || fail "git not found"
command -v sha256sum >/dev/null || fail "sha256sum not found"

actual_rustc="$(rustc --version | awk '{print $2}')"
if [[ "${actual_rustc}" != "${RUST_TOOLCHAIN}" ]]; then
  fail "toolchain mismatch: rustc ${actual_rustc} installed, ${RUST_TOOLCHAIN} pinned.
       Install it with: rustup toolchain install ${RUST_TOOLCHAIN} && rustup default ${RUST_TOOLCHAIN}
       Building with another toolchain produces a different hash by design."
fi

echo "==> dirgha-code ${DIRGHA_COMMIT:0:7} (${CRATE}), rustc ${actual_rustc}"

# Rust embeds the absolute source path of every file it compiles, including crate
# sources under `$CARGO_HOME/registry` and the checkout below `WORK_DIR`. Left alone,
# those paths make the hash a property of the builder's machine rather than of the
# pinned inputs. Remap both roots to fixed prefixes so any machine with the pinned
# toolchain produces the same bytes.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${CARGO_HOME_DIR}=/cargo --remap-path-prefix=${WORK_DIR}=/src"
echo "==> remapping ${CARGO_HOME_DIR} -> /cargo, ${WORK_DIR} -> /src"

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"
git -C "${WORK_DIR}" init --quiet
git -C "${WORK_DIR}" remote add origin "${DIRGHA_REPO}"
git -C "${WORK_DIR}" fetch --quiet --depth 1 origin "${DIRGHA_COMMIT}" \
  || fail "could not fetch ${DIRGHA_COMMIT} from ${DIRGHA_REPO}"
git -C "${WORK_DIR}" checkout --quiet FETCH_HEAD

if rustup target list --installed | grep -qx "${WASM_TARGET}"; then
  echo "==> ${WASM_TARGET} already installed"
else
  echo "==> installing ${WASM_TARGET}"
  rustup target add "${WASM_TARGET}"
fi

echo "==> cargo build --release --target ${WASM_TARGET} -p ${CRATE}"
cargo build --release --target "${WASM_TARGET}" -p "${CRATE}" --manifest-path "${WORK_DIR}/Cargo.toml"

BUILT="${WORK_DIR}/target/${WASM_TARGET}/release/${ARTIFACT}"
[[ -f "${BUILT}" ]] || fail "expected artifact missing: ${BUILT}"

built_hash="$(sha256sum "${BUILT}" | awk '{print $1}')"
echo "==> built ${BUILT}"
echo "    size   $(stat -c %s "${BUILT}") bytes"
echo "    sha256 ${built_hash}"

# The gate must export the allocator: `arnikoMiddleware` uses it to place the
# payload, and a binary without it is a pre-4567e1d build the shield rejects.
if command -v node >/dev/null; then
  node -e '
    const fs = require("fs");
    const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
    const names = WebAssembly.Module.exports(mod).map((e) => e.name);
    for (const required of ["memory", "lokahi_alloc", "lokahi_free", "lokahi_c_abi_evaluate_utf8"]) {
      if (!names.includes(required)) {
        console.error(`error: artifact does not export ${required}`);
        process.exit(1);
      }
    }
    console.log("    exports " + names.join(", "));
  ' "${BUILT}" || fail "artifact is missing a required export"
fi

# The remap above has to have covered every path the compiler embeds. If the
# builder's own directories survive into the artifact, the hash describes this
# machine instead of the pinned source and toolchain, and the check below would
# reject a correct rebuild from anywhere else.
for leak in "${CARGO_HOME_DIR}" "${WORK_DIR}" "${HOME}"; do
  if [[ -n "${leak}" ]] && grep -a -F -q "${leak}" "${BUILT}"; then
    fail "artifact embeds the build machine's path '${leak}'.
       Widen the --remap-path-prefix flags above; the checksum must not depend
       on where this ran."
  fi
done
echo "    paths  no build-machine paths embedded"

if [[ "${write}" -eq 1 ]]; then
  mkdir -p "${DEST_DIR}"
  cp "${BUILT}" "${DEST}"
  echo "${built_hash}  wasm/${ARTIFACT}" > "${CHECKSUM_FILE}"
  echo "==> installed wasm/${ARTIFACT} and rewrote its checksum"
  exit 0
fi

[[ -f "${CHECKSUM_FILE}" ]] || fail "no recorded checksum at ${CHECKSUM_FILE}"

expected_hash="$(awk '{print $1}' "${CHECKSUM_FILE}")"
if [[ "${built_hash}" != "${expected_hash}" ]]; then
  fail "rebuilt artifact does not match the recorded checksum.
       expected ${expected_hash}
       actual   ${built_hash}
       The vendored wasm and the build inputs disagree. Either the binary was
       replaced without rebuilding (restore it and rebuild), or the source or
       toolchain moved (bump DIRGHA_COMMIT / RUST_TOOLCHAIN and re-run --write)."
fi

echo "==> checksum matches ${CHECKSUM_FILE}"
